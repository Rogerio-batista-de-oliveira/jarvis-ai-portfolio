"""Read-only transaction recovery planning.
Plans are deterministic proposals, not authorization.
This module never executes recovery operations.
"""
import hashlib
import hmac
import json
import re
from pathlib import Path
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools import transaction_recovery as recovery
PLAN_VERSION = 1
MAX_PLAN_BYTES = 262144
ACTIONABLE_STRATEGIES = frozenset({
    "FINALIZE_ROLLBACK",
    "COMMIT_METADATA",
    "FINALIZE_COMMIT",
})
def _canonical_bytes(value) -> bytes:
    """Serialize a value deterministically."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False
    ).encode("utf-8")
def _fingerprint(value) -> str:
    """Calculate a deterministic SHA-256 fingerprint."""
    return hashlib.sha256(
        _canonical_bytes(value)
    ).hexdigest()
def _seal_plan(plan: dict) -> dict:
    """Attach an integrity fingerprint to a plan."""
    if "plan_id" in plan:
        raise ValueError("plan_already_sealed")
    result = dict(plan)
    result["plan_id"] = _fingerprint(plan)
    if len(_canonical_bytes(result)) > MAX_PLAN_BYTES:
        raise ValueError("plan_too_large")
    return result
def _transition_step(
    current_state: str,
    new_state: str
) -> dict:
    """Describe a legal journal transition."""
    if current_state not in journal.TRANSITIONS:
        raise ValueError("unknown_transaction_state")
    if new_state not in journal.TRANSITIONS[current_state]:
        raise ValueError("invalid_planned_transition")
    return {
        "action": "TRANSITION_JOURNAL",
        "expected_state": current_state,
        "new_state": new_state,
    }
def _build_steps(
    record: dict,
    diagnosis: dict
) -> tuple[str, list]:
    """Translate a diagnosis into a conservative proposal."""
    state = record["state"]
    decision = diagnosis["decision"]
    steps = []
    if decision == "TERMINAL":
        return "NO_ACTION", steps
    if decision == "BLOCKED":
        return "BLOCKED", steps
    if decision == "MANUAL_REVIEW":
        return "MANUAL_REVIEW", steps
    if record["version"] != 2:
        return "MANUAL_REVIEW", steps
    if decision == "ROLLBACK_CANDIDATE":
        if (
            diagnosis["source_status"] != "MATCH"
            or diagnosis["destination_status"] != "MISSING"
            or diagnosis["metadata_status"] != "BEFORE"
        ):
            raise ValueError("rollback_precondition_mismatch")
        steps.append(
            _transition_step(
                state,
                "ROLLED_BACK"
            )
        )
        return "FINALIZE_ROLLBACK", steps
    if decision == "METADATA_PENDING":
        if (
            diagnosis["source_status"] != "MISSING"
            or diagnosis["destination_status"] != "MATCH"
            or diagnosis["metadata_status"] != "BEFORE"
        ):
            raise ValueError("metadata_precondition_mismatch")
        if state == "PREPARED":
            steps.append(
                _transition_step(
                    state,
                    "FILE_MOVED"
                )
            )
            state = "FILE_MOVED"
        if state not in {
            "FILE_MOVED",
            "RECOVERY_REQUIRED"
        }:
            raise ValueError("invalid_metadata_pending_state")
        snapshot = record["recovery"]
        steps.append({
            "action": "APPLY_METADATA_SNAPSHOT",
            "metadata_key": snapshot["metadata_key"],
            "expected_entry": snapshot["metadata_before"],
            "replacement_entry": snapshot["metadata_after"],
        })
        if state == "FILE_MOVED":
            steps.append(
                _transition_step(
                    state,
                    "METADATA_COMMITTED"
                )
            )
            state = "METADATA_COMMITTED"
        steps.append(
            _transition_step(
                state,
                "COMPLETED"
            )
        )
        return "COMMIT_METADATA", steps
    if decision == "COMPLETE_CANDIDATE":
        if (
            diagnosis["source_status"] != "MISSING"
            or diagnosis["destination_status"] != "MATCH"
            or diagnosis["metadata_status"] != "AFTER"
        ):
            raise ValueError("completion_precondition_mismatch")
        if state == "FILE_MOVED":
            steps.append(
                _transition_step(
                    state,
                    "METADATA_COMMITTED"
                )
            )
            state = "METADATA_COMMITTED"
        if state not in {
            "METADATA_COMMITTED",
            "RECOVERY_REQUIRED"
        }:
            raise ValueError("invalid_completion_state")
        steps.append(
            _transition_step(
                state,
                "COMPLETED"
            )
        )
        return "FINALIZE_COMMIT", steps
    return "BLOCKED", []
def _build_plan(
    record: dict,
    diagnosis: dict,
    metadata: dict
) -> dict:
    """Create a deterministic, non-authorizing recovery plan."""
    journal._validate_record(record)
    strategy, steps = _build_steps(
        record,
        diagnosis
    )
    actionable = (
        strategy in ACTIONABLE_STRATEGIES
    )
    target_state = None
    if strategy == "FINALIZE_ROLLBACK":
        target_state = "ROLLED_BACK"
    elif strategy in {
        "COMMIT_METADATA",
        "FINALIZE_COMMIT"
    }:
        target_state = "COMPLETED"
    plan = {
        "plan_version": PLAN_VERSION,
        "transaction_id": record["transaction_id"],
        "transaction_version": record["version"],
        "operation": record["operation"],
        "expected_state": record["state"],
        "expected_revision": record["revision"],
        "source": record["source"],
        "destination": record["destination"],
        "identity": record["identity"],
        "decision": diagnosis["decision"],
        "reason": diagnosis["reason"],
        "strategy": strategy,
        "target_state": target_state,
        "actionable": actionable,
        "read_only": True,
        "execution_authorized": False,
        "requires_confirmation": actionable,
        "requires_revalidation": actionable,
        "preconditions": {
            "source_status": diagnosis["source_status"],
            "destination_status": diagnosis["destination_status"],
            "metadata_status": diagnosis["metadata_status"],
            "record_sha256": _fingerprint(record),
            "metadata_sha256": _fingerprint(metadata),
        },
        "steps": steps,
    }
    return _seal_plan(plan)
def _planning_error(reason: str, error=None) -> dict:
    result = {
        "success": False,
        "read_only": True,
        "execution_authorized": False,
        "actionable": False,
        "strategy": "BLOCKED",
        "reason": reason,
        "plan": None,
    }
    if error is not None:
        result["error_type"] = type(error).__name__
    return result
@fs._synchronized_quarantine
def create_recovery_plan(identifier: str) -> dict:
    """Generate a fresh plan from persistent state."""
    with journal._JOURNAL_LOCK:
        try:
            record = journal.load_transaction(identifier)
            if record["state"] in journal.TERMINAL_STATES:
                metadata = {}
            else:
                journal._validate_storage_path(
                    fs._get_quarantine_metadata_path()
                )
                metadata = (
                    fs._load_validated_quarantine_metadata()
                )
            diagnosis = recovery._diagnose_record(
                record,
                metadata
            )
            plan = _build_plan(
                record,
                diagnosis,
                metadata
            )
            # Reject changes observed during planning.
            current_record = journal.load_transaction(
                identifier
            )
            if current_record != record:
                return _planning_error(
                    "transaction_changed_during_planning"
                )
            if record["state"] not in journal.TERMINAL_STATES:
                journal._validate_storage_path(
                    fs._get_quarantine_metadata_path()
                )
                current_metadata = (
                    fs._load_validated_quarantine_metadata()
                )
                if current_metadata != metadata:
                    return _planning_error(
                        "metadata_changed_during_planning"
                    )
                current_diagnosis = (
                    recovery._diagnose_record(
                        current_record,
                        current_metadata
                    )
                )
                if current_diagnosis != diagnosis:
                    return _planning_error(
                        "filesystem_changed_during_planning"
                    )
            return {
                "success": plan["strategy"] != "BLOCKED",
                "read_only": True,
                "execution_authorized": False,
                "actionable": plan["actionable"],
                "strategy": plan["strategy"],
                "reason": plan["reason"],
                "plan": plan,
            }
        except Exception as error:
            return _planning_error(
                "recovery_planning_failed",
                error
            )
def verify_plan_integrity(plan: dict) -> bool:
    """Check the fingerprint, not authorization or freshness."""
    try:
        if type(plan) is not dict:
            return False
        if type(plan.get("plan_version")) is not int:
            return False
        if plan["plan_version"] != PLAN_VERSION:
            return False
        identifier = plan.get("plan_id")
        if type(identifier) is not str:
            return False
        if re.fullmatch(
            r"[0-9a-f]{64}",
            identifier
        ) is None:
            return False
        if plan.get("read_only") is not True:
            return False
        if plan.get("execution_authorized") is not False:
            return False
        if len(_canonical_bytes(plan)) > MAX_PLAN_BYTES:
            return False
        payload = {
            key: value
            for key, value in plan.items()
            if key != "plan_id"
        }
        calculated = _fingerprint(payload)
        return hmac.compare_digest(
            calculated,
            identifier
        )
    except Exception:
        return False
@fs._synchronized_quarantine
def revalidate_recovery_plan(plan: dict) -> dict:
    """Compare a submitted plan with a newly generated plan."""
    result = {
        "success": False,
        "valid": False,
        "fresh": False,
        "actionable": False,
        "read_only": True,
        "execution_authorized": False,
    }
    try:
        if not verify_plan_integrity(plan):
            result["reason"] = "invalid_plan_integrity"
            return result
        identifier = plan.get("transaction_id")
        if type(identifier) is not str:
            result["reason"] = "invalid_transaction_identifier"
            return result
        with journal._JOURNAL_LOCK:
            current = create_recovery_plan(identifier)
            fresh_plan = current.get("plan")
            if fresh_plan is None:
                result["reason"] = "fresh_plan_unavailable"
                return result
            if (
                _canonical_bytes(fresh_plan)
                != _canonical_bytes(plan)
            ):
                result["reason"] = "stale_or_modified_plan"
                return result
            result["valid"] = True
            result["fresh"] = True
            result["actionable"] = (
                fresh_plan["actionable"]
            )
            result["success"] = (
                current["success"]
            )
            result["reason"] = "plan_revalidated"
            result["plan_id"] = (
                fresh_plan["plan_id"]
            )
            return result
    except Exception as error:
        result["reason"] = "plan_revalidation_failed"
        result["error_type"] = type(error).__name__
        return result
