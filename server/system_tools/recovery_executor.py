"""Internal recovery execution prototype.
Never expose this module directly to an AI model.
Authorization must be supplied by a trusted backend.
The authorization provider must atomically consume
a valid, single-use authorization bound to the plan.
This module never moves or deletes user files.
"""
import copy
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools import transaction_recovery as recovery
from system_tools import recovery_planner as planner
EXECUTOR_VERSION = 1
ALLOWED_STRATEGIES = frozenset({
    "FINALIZE_ROLLBACK",
    "COMMIT_METADATA",
    "FINALIZE_COMMIT",
})
ALLOWED_ACTIONS = frozenset({
    "TRANSITION_JOURNAL",
    "APPLY_METADATA_SNAPSHOT",
})
MAX_EXECUTION_STEPS = 4
def _execution_result(
    identifier=None,
    plan_id=None
) -> dict:
    return {
        "success": False,
        "executor_version": EXECUTOR_VERSION,
        "transaction_id": identifier,
        "plan_id": plan_id,
        "authorization_consumed": False,
        "execution_started": False,
        "steps_completed": 0,
        "steps": [],
        "transaction_state": None,
        "recovery_required": None,
        "user_files_moved": False,
        "user_files_deleted": False,
        "reason": None,
    }
def _require_single_pending_transaction(
    identifier: str
) -> None:
    report = recovery.diagnose_pending_transactions(
        limit=2
    )
    if report.get("complete") is not True:
        raise RuntimeError(
            "journal_scan_incomplete"
        )
    if report.get("success") is not True:
        raise RuntimeError(
            "journal_diagnosis_failed"
        )
    if report.get("artifact_count") != 0:
        raise RuntimeError(
            "unresolved_journal_artifacts"
        )
    if report.get("blocked_count") != 0:
        raise RuntimeError(
            "blocked_journal_transactions"
        )
    if report.get("pending_count") != 1:
        raise RuntimeError(
            "single_pending_transaction_required"
        )
    details = report.get("transactions")
    if type(details) is not list:
        raise RuntimeError(
            "invalid_journal_report"
        )
    if len(details) != 1:
        raise RuntimeError(
            "unexpected_transaction_report"
        )
    if details[0].get("transaction_id") != identifier:
        raise RuntimeError(
            "pending_transaction_mismatch"
        )
def _load_metadata() -> dict:
    journal._validate_storage_path(
        fs._get_quarantine_metadata_path()
    )
    return fs._load_validated_quarantine_metadata()
def _require_record(
    identifier: str,
    expected_record: dict
) -> dict:
    current = journal.load_transaction(
        identifier
    )
    if current != expected_record:
        raise RuntimeError(
            "transaction_record_changed"
        )
    return current
def _require_physical_state(
    record: dict,
    strategy: str
) -> None:
    from pathlib import Path
    source = Path(record["source"])
    destination = Path(record["destination"])
    journal._validate_operation_paths(
        record["operation"],
        record["source"],
        record["destination"]
    )
    journal._validate_storage_path(source)
    journal._validate_storage_path(destination)
    workspace_path = (
        source
        if record["operation"] == "delete"
        else destination
    )
    if not fs.is_path_allowed(
        str(workspace_path)
    ):
        raise RuntimeError(
            "workspace_path_not_allowed"
        )
    if source.resolve(strict=False) != source:
        raise RuntimeError(
            "source_path_changed"
        )
    if destination.resolve(
        strict=False
    ) != destination:
        raise RuntimeError(
            "destination_path_changed"
        )
    source_status = (
        recovery._inspect_transaction_path(
            source,
            record
        )
    )
    destination_status = (
        recovery._inspect_transaction_path(
            destination,
            record
        )
    )
    if strategy == "FINALIZE_ROLLBACK":
        expected = ("MATCH", "MISSING")
    else:
        expected = ("MISSING", "MATCH")
    if (
        source_status,
        destination_status
    ) != expected:
        raise RuntimeError(
            "physical_transaction_state_changed"
        )
def _require_metadata(
    expected_metadata: dict
) -> dict:
    current = _load_metadata()
    if current != expected_metadata:
        raise RuntimeError(
            "quarantine_metadata_changed"
        )
    return current
def _apply_metadata_snapshot(
    record: dict,
    step: dict,
    expected_metadata: dict
) -> dict:
    if record["version"] != 2:
        raise RuntimeError(
            "recovery_snapshots_required"
        )
    if record["state"] not in {
        "FILE_MOVED",
        "RECOVERY_REQUIRED",
    }:
        raise RuntimeError(
            "invalid_metadata_execution_state"
        )
    snapshot = record["recovery"]
    expected_step = {
        "action": "APPLY_METADATA_SNAPSHOT",
        "metadata_key": snapshot["metadata_key"],
        "expected_entry": snapshot["metadata_before"],
        "replacement_entry": snapshot["metadata_after"],
    }
    if step != expected_step:
        raise RuntimeError(
            "metadata_step_mismatch"
        )
    current = _require_metadata(
        expected_metadata
    )
    key = snapshot["metadata_key"]
    if current.get(key) != snapshot["metadata_before"]:
        raise RuntimeError(
            "metadata_before_snapshot_mismatch"
        )
    if snapshot["metadata_before"] == snapshot["metadata_after"]:
        raise RuntimeError(
            "indistinguishable_metadata_snapshots"
        )
    updated = copy.deepcopy(current)
    replacement = snapshot["metadata_after"]
    if replacement is None:
        updated.pop(key, None)
    else:
        updated[key] = copy.deepcopy(
            replacement
        )
    fs._validate_quarantine_index(
        updated,
        journal._quarantine_root()
    )
    _require_record(
        record["transaction_id"],
        record
    )
    _require_physical_state(
        record,
        "COMMIT_METADATA"
    )
    _require_metadata(current)
    fs._save_validated_quarantine_metadata(
        updated
    )
    _require_metadata(updated)
    return updated
def _execute_transition(
    record: dict,
    step: dict,
    strategy: str,
    expected_metadata: dict
) -> dict:
    if set(step) != {
        "action",
        "expected_state",
        "new_state",
    }:
        raise RuntimeError(
            "invalid_transition_step"
        )
    current_state = step["expected_state"]
    new_state = step["new_state"]
    if record["state"] != current_state:
        raise RuntimeError(
            "unexpected_transaction_state"
        )
    if new_state not in journal.TRANSITIONS[
        current_state
    ]:
        raise RuntimeError(
            "forbidden_journal_transition"
        )
    metadata = _require_metadata(
        expected_metadata
    )
    status = recovery._inspect_metadata(
        record,
        metadata
    )
    if new_state == "ROLLED_BACK":
        if (
            strategy != "FINALIZE_ROLLBACK"
            or status != "BEFORE"
        ):
            raise RuntimeError(
                "rollback_preconditions_failed"
            )
    elif new_state == "FILE_MOVED":
        if (
            strategy != "COMMIT_METADATA"
            or status != "BEFORE"
        ):
            raise RuntimeError(
                "file_moved_preconditions_failed"
            )
    elif new_state in {
        "METADATA_COMMITTED",
        "COMPLETED",
    }:
        if (
            strategy == "FINALIZE_ROLLBACK"
            or status != "AFTER"
        ):
            raise RuntimeError(
                "commit_preconditions_failed"
            )
    else:
        raise RuntimeError(
            "unsupported_execution_transition"
        )
    _require_record(
        record["transaction_id"],
        record
    )
    _require_physical_state(
        record,
        strategy
    )
    _require_metadata(expected_metadata)
    updated = journal.transition_transaction(
        record["transaction_id"],
        current_state,
        new_state
    )
    if updated["state"] != new_state:
        raise RuntimeError(
            "transition_state_mismatch"
        )
    if updated["revision"] != record["revision"] + 1:
        raise RuntimeError(
            "transition_revision_mismatch"
        )
    immutable_fields = set(record) - {
        "state",
        "revision",
        "updated_at",
    }
    for field in immutable_fields:
        if updated[field] != record[field]:
            raise RuntimeError(
                "transaction_immutable_field_changed"
            )
    return _require_record(
        record["transaction_id"],
        updated
    )
def _verify_final_state(
    record: dict,
    plan: dict,
    expected_metadata: dict
) -> None:
    current = _require_record(
        record["transaction_id"],
        record
    )
    if current["state"] != plan["target_state"]:
        raise RuntimeError(
            "final_transaction_state_mismatch"
        )
    if current["state"] not in journal.TERMINAL_STATES:
        raise RuntimeError(
            "transaction_not_terminal"
        )
    _require_physical_state(
        current,
        plan["strategy"]
    )
    metadata = _require_metadata(
        expected_metadata
    )
    status = recovery._inspect_metadata(
        current,
        metadata
    )
    expected_status = (
        "BEFORE"
        if current["state"] == "ROLLED_BACK"
        else "AFTER"
    )
    if status != expected_status:
        raise RuntimeError(
            "final_metadata_state_mismatch"
        )
def _inspect_execution_failure(
    identifier: str,
    result: dict
) -> None:
    try:
        current = journal.load_transaction(
            identifier
        )
        result["transaction_state"] = (
            current["state"]
        )
        result["recovery_required"] = (
            current["state"]
            not in journal.TERMINAL_STATES
        )
        if not result["recovery_required"]:
            result["manual_review_required"] = True
    except Exception:
        result["recovery_required"] = None
        result["manual_review_required"] = True
@fs._synchronized_quarantine
def execute_recovery_plan(
    plan: dict,
    *,
    authorization_id=None,
    consume_authorization=None
) -> dict:
    """Execute a fresh recovery plan through a trusted gate.
    consume_authorization must be a trusted backend
    callable accepting:
        authorization_id, plan_id, transaction_id
    It must atomically validate and consume a single-use
    authorization. Only an exact True return is accepted.
    This prototype does not implement that provider.
    """
    result = _execution_result()
    identifier = None
    with journal._JOURNAL_LOCK:
        try:
            if not planner.verify_plan_integrity(plan):
                result["reason"] = (
                    "invalid_plan_integrity"
                )
                return result
            submitted = copy.deepcopy(plan)
            identifier = submitted["transaction_id"]
            result = _execution_result(
                identifier,
                submitted["plan_id"]
            )
            if submitted.get("actionable") is not True:
                result["reason"] = (
                    "plan_not_actionable"
                )
                return result
            if submitted["strategy"] not in ALLOWED_STRATEGIES:
                result["reason"] = (
                    "unsupported_recovery_strategy"
                )
                return result
            if (
                type(authorization_id) is not str
                or not authorization_id.strip()
                or not callable(consume_authorization)
            ):
                result["reason"] = (
                    "authorization_required"
                )
                return result
            checked = (
                planner.revalidate_recovery_plan(
                    submitted
                )
            )
            if not all(
                checked.get(field) is True
                for field in (
                    "success",
                    "valid",
                    "fresh",
                    "actionable",
                )
            ):
                result["reason"] = (
                    "plan_revalidation_failed"
                )
                return result
            _require_single_pending_transaction(
                identifier
            )
            fresh_result = (
                planner.create_recovery_plan(
                    identifier
                )
            )
            fresh = fresh_result.get("plan")
            if (
                fresh_result.get("success") is not True
                or fresh is None
                or planner._canonical_bytes(fresh)
                != planner._canonical_bytes(submitted)
            ):
                raise RuntimeError(
                    "fresh_plan_mismatch"
                )
            steps = fresh["steps"]
            if (
                type(steps) is not list
                or not 1 <= len(steps) <= MAX_EXECUTION_STEPS
            ):
                raise RuntimeError(
                    "invalid_execution_step_count"
                )
            for step in steps:
                if step.get("action") not in ALLOWED_ACTIONS:
                    raise RuntimeError(
                        "unsupported_execution_action"
                    )
            record = journal.load_transaction(
                identifier
            )
            metadata = _load_metadata()
            if planner._fingerprint(record) != (
                fresh["preconditions"]["record_sha256"]
            ):
                raise RuntimeError(
                    "record_fingerprint_changed"
                )
            if planner._fingerprint(metadata) != (
                fresh["preconditions"]["metadata_sha256"]
            ):
                raise RuntimeError(
                    "metadata_fingerprint_changed"
                )
            _require_physical_state(
                record,
                fresh["strategy"]
            )
            authorized = consume_authorization(
                authorization_id,
                fresh["plan_id"],
                identifier
            )
            if authorized is not True:
                result["reason"] = (
                    "authorization_denied"
                )
                return result
            result["authorization_consumed"] = True
            # Revalidate again after authorization.
            checked = (
                planner.revalidate_recovery_plan(
                    fresh
                )
            )
            if not all(
                checked.get(field) is True
                for field in (
                    "success",
                    "valid",
                    "fresh",
                    "actionable",
                )
            ):
                raise RuntimeError(
                    "plan_changed_after_authorization"
                )
            _require_single_pending_transaction(
                identifier
            )
            _require_record(
                identifier,
                record
            )
            _require_metadata(metadata)
            # Execute only regenerated steps.
            for step in steps:
                _require_single_pending_transaction(
                    identifier
                )
                _require_record(
                    identifier,
                    record
                )
                _require_physical_state(
                    record,
                    fresh["strategy"]
                )
                _require_metadata(metadata)
                result["execution_started"] = True
                action = step["action"]
                if action == "APPLY_METADATA_SNAPSHOT":
                    metadata = _apply_metadata_snapshot(
                        record,
                        step,
                        metadata
                    )
                elif action == "TRANSITION_JOURNAL":
                    record = _execute_transition(
                        record,
                        step,
                        fresh["strategy"],
                        metadata
                    )
                else:
                    raise RuntimeError(
                        "unsupported_execution_action"
                    )
                result["steps_completed"] += 1
                result["steps"].append({
                    "action": action,
                    "success": True,
                })
            _verify_final_state(
                record,
                fresh,
                metadata
            )
            result["success"] = True
            result["transaction_state"] = (
                record["state"]
            )
            result["recovery_required"] = False
            result["reason"] = (
                "recovery_execution_completed"
            )
            return result
        except Exception as error:
            result["reason"] = (
                "recovery_execution_failed"
                if result["execution_started"]
                else "recovery_execution_blocked"
            )
            result["error_type"] = (
                type(error).__name__
            )
            result["error"] = str(error)
            if identifier is not None:
                _inspect_execution_failure(
                    identifier,
                    result
                )
            return result
