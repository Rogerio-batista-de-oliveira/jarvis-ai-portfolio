"""Read-only interrupted recovery reconciliation.
Trusted backend component.
Never retries an interrupted recovery.
Never approves or consumes an authorization.
Never removes a protected action.
Never changes transaction journal records.
Not an HTTP endpoint or AI-callable tool.
"""
import re
import sqlite3
from contextlib import closing
from permissions.permission_manager import (
    PermissionManager,
    PendingAction,
)
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools import recovery_authorization as authorization
from system_tools import recovery_permission_bridge as bridge
INTERRUPTED_RECOVERY_VERSION = 1
MAX_AUTHORIZATION_RECORDS = 1000
ACTIVE_STATES = frozenset({
    "PENDING",
    "APPROVED",
})
INACTIVE_STATES = frozenset({
    "CANCELLED",
    "EXPIRED",
})
TERMINAL_TRANSACTION_STATES = frozenset({
    "COMPLETED",
    "ROLLED_BACK",
})
def _valid_hex(value, length):
    return (
        type(value) is str
        and len(value) == length
        and re.fullmatch(
            r"[0-9a-f]+",
            value,
        ) is not None
    )
def _base_result(action_id=None):
    return {
        "success": False,
        "action_id": action_id,
        "read_only": True,
        "execution_authorized": False,
        "automatic_retry_allowed": False,
        "discard_authorized": False,
        "manual_review_required": True,
        "decision": "MANUAL_REVIEW",
    }
def _validate_authorization_record(
    record,
    transaction_id,
):
    if type(record) is not dict:
        raise ValueError(
            "invalid_authorization_record"
        )
    if not _valid_hex(
        record.get("authorization_id"),
        64,
    ):
        raise ValueError(
            "invalid_authorization_identifier"
        )
    if not _valid_hex(
        record.get("plan_id"),
        64,
    ):
        raise ValueError(
            "invalid_plan_identifier"
        )
    if record.get(
        "transaction_id"
    ) != transaction_id:
        raise ValueError(
            "authorization_transaction_mismatch"
        )
    state = record.get("state")
    if state not in authorization.STATES:
        raise ValueError(
            "invalid_authorization_state"
        )
    for field in (
        "created_at",
        "updated_at",
        "expires_at",
    ):
        value = record.get(field)
        if (
            type(value) is not int
            or value < 0
        ):
            raise ValueError(
                "invalid_authorization_timestamp"
            )
    created = record["created_at"]
    updated = record["updated_at"]
    expires = record["expires_at"]
    if (
        updated < created
        or expires <= created
    ):
        raise ValueError(
            "invalid_authorization_timeline"
        )
    for field in (
        "approved_at",
        "consumed_at",
    ):
        value = record.get(field)
        if value is not None:
            if (
                type(value) is not int
                or not created <= value <= updated
                or value >= expires
            ):
                raise ValueError(
                    "invalid_authorization_timestamp"
                )
    approved = record.get("approved_at")
    consumed = record.get("consumed_at")
    if state in (
        "APPROVED",
        "CONSUMED",
    ) and approved is None:
        raise ValueError(
            "missing_approval_timestamp"
        )
    if state == "CONSUMED":
        if (
            consumed is None
            or consumed < approved
        ):
            raise ValueError(
                "invalid_consumption_timestamp"
            )
    elif consumed is not None:
        raise ValueError(
            "unexpected_consumption_timestamp"
        )
    if (
        state == "PENDING"
        and approved is not None
    ):
        raise ValueError(
            "unexpected_approval_timestamp"
        )
def _read_authorizations(transaction_id):
    if not _valid_hex(
        transaction_id,
        32,
    ):
        raise ValueError(
            "invalid_transaction_identifier"
        )
    path = authorization._validate_database_storage()
    if not path.exists():
        return None
    uri = path.as_uri() + "?mode=ro"
    with closing(
        sqlite3.connect(
            uri,
            uri=True,
            timeout=5.0,
        )
    ) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "PRAGMA query_only = ON"
        )
        connection.execute(
            "PRAGMA trusted_schema = OFF"
        )
        connection.execute("BEGIN")
        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]
        if version != 2:
            raise RuntimeError(
                "unsupported_authorization_schema"
            )
        clock_rows = connection.execute("""
            SELECT
                singleton,
                max_observed_at,
                rollback_count
            FROM recovery_clock_guard
            LIMIT 2
        """).fetchall()
        if len(clock_rows) != 1:
            raise RuntimeError(
                "invalid_clock_guard"
            )
        clock = clock_rows[0]
        if (
            clock["singleton"] != 1
            or type(clock["max_observed_at"]) is not int
            or clock["max_observed_at"] < 0
            or type(clock["rollback_count"]) is not int
            or clock["rollback_count"] < 0
        ):
            raise RuntimeError(
                "invalid_clock_guard"
            )
        rows = connection.execute("""
            SELECT
                authorization_id,
                plan_id,
                transaction_id,
                state,
                created_at,
                expires_at,
                updated_at,
                approved_at,
                consumed_at
            FROM recovery_authorizations
            WHERE transaction_id = ?
            ORDER BY created_at, authorization_id
            LIMIT ?
        """, (
            transaction_id,
            MAX_AUTHORIZATION_RECORDS + 1,
        )).fetchall()
        if len(rows) > MAX_AUTHORIZATION_RECORDS:
            raise RuntimeError(
                "authorization_inventory_limit"
            )
        records = [
            dict(row)
            for row in rows
        ]
        for record in records:
            _validate_authorization_record(
                record,
                transaction_id,
            )
        active = [
            record
            for record in records
            if record["state"] in ACTIVE_STATES
        ]
        if len(active) > 1:
            raise RuntimeError(
                "multiple_active_authorizations"
            )
        now = authorization._now()
        if (
            type(now) is not int
            or now < 0
            or now > 9223372036854775807
        ):
            raise RuntimeError(
                "invalid_system_clock"
            )
        return {
            "records": records,
            "clock_rollback_detected": (
                now < clock["max_observed_at"]
            ),
        }
def _classify(
    transaction,
    snapshot,
    plan_id,
):
    if snapshot is None:
        return "AUTHORIZATION_STORAGE_MISSING"
    if snapshot["clock_rollback_detected"]:
        return "MANUAL_REVIEW"
    records = snapshot["records"]
    if any(
        record["state"] in ACTIVE_STATES
        and record["plan_id"] != plan_id
        for record in records
    ):
        return "MANUAL_REVIEW"
    if any(
        record["state"] in ACTIVE_STATES
        for record in records
    ):
        return "ACTIVE_AUTHORIZATION"
    if transaction["state"] in (
        TERMINAL_TRANSACTION_STATES
    ):
        return "TERMINAL_STATE_REVIEW"
    matching = [
        record
        for record in records
        if record["plan_id"] == plan_id
    ]
    if any(
        record["state"] == "CONSUMED"
        for record in matching
    ):
        return "EXECUTION_OUTCOME_REVIEW"
    if matching and all(
        record["state"] in INACTIVE_STATES
        for record in matching
    ):
        return "INACTIVE_AUTHORIZATION"
    if records:
        return "MANUAL_REVIEW"
    return "NO_AUTHORIZATION"
class InterruptedRecoveryResolver:
    def __init__(
        self,
        permission_manager,
    ):
        if not isinstance(
            permission_manager,
            PermissionManager,
        ):
            raise TypeError(
                "invalid_permission_manager"
            )
        self._permissions = permission_manager
    @fs._synchronized_quarantine
    def diagnose_interrupted_recovery(
        self,
        action_id,
    ):
        if not bridge._valid_action_id(
            action_id
        ):
            result = _base_result()
            result["reason"] = (
                "invalid_action_identifier"
            )
            return result
        result = _base_result(action_id)
        try:
            with journal._JOURNAL_LOCK:
                if self._permissions.get_action_status(
                    action_id
                ) != "interrupted":
                    result["reason"] = (
                        "interrupted_action_not_found"
                    )
                    return result
                rows = (
                    self._permissions
                    .list_interrupted_actions()
                )
                matching = [
                    row
                    for row in rows
                    if row.get("action_id") == action_id
                ]
                if len(matching) != 1:
                    result["reason"] = (
                        "invalid_interrupted_action"
                    )
                    return result
                row = matching[0]
                if row.get(
                    "tool_name"
                ) != bridge.RECOVERY_ACTION:
                    result["reason"] = (
                        "not_recovery_action"
                    )
                    return result
                action = PendingAction(
                    action_id=row["action_id"],
                    tool_name=row["tool_name"],
                    arguments=row["arguments"],
                    description=row["description"],
                    created_at=row["created_at"],
                )
                plan = bridge._validate_action(
                    action
                )
                transaction_id = plan[
                    "transaction_id"
                ]
                plan_id = plan["plan_id"]
                if not _valid_hex(
                    transaction_id,
                    32,
                ):
                    raise ValueError(
                        "invalid_transaction_identifier"
                    )
                transaction = (
                    journal.load_transaction(
                        transaction_id
                    )
                )
                if (
                    transaction["transaction_id"]
                    != transaction_id
                    or transaction["operation"]
                    != plan["operation"]
                    or transaction["source"]
                    != plan["source"]
                    or transaction["destination"]
                    != plan["destination"]
                    or transaction["identity"]
                    != plan["identity"]
                    or transaction["version"]
                    != plan["transaction_version"]
                    or transaction["revision"]
                    < plan["expected_revision"]
                ):
                    raise RuntimeError(
                        "transaction_binding_mismatch"
                    )
                snapshot = _read_authorizations(
                    transaction_id
                )
                decision = _classify(
                    transaction,
                    snapshot,
                    plan_id,
                )
                if self._permissions.get_action_status(
                    action_id
                ) != "interrupted":
                    raise RuntimeError(
                        "action_state_changed"
                    )
                current_rows = [
                    item
                    for item in (
                        self._permissions
                        .list_interrupted_actions()
                    )
                    if item.get("action_id") == action_id
                ]
                if current_rows != [row]:
                    raise RuntimeError(
                        "action_record_changed"
                    )
                if journal.load_transaction(
                    transaction_id
                ) != transaction:
                    raise RuntimeError(
                        "transaction_state_changed"
                    )
                if _read_authorizations(
                    transaction_id
                ) != snapshot:
                    raise RuntimeError(
                        "authorization_state_changed"
                    )
                records = (
                    snapshot["records"]
                    if snapshot is not None
                    else []
                )
                counts = {
                    state: 0
                    for state in sorted(
                        authorization.STATES
                    )
                }
                for record in records:
                    counts[record["state"]] += 1
                result.update({
                    "success": True,
                    "plan_id": plan_id,
                    "transaction_id": transaction_id,
                    "transaction_state": (
                        transaction["state"]
                    ),
                    "transaction_revision": (
                        transaction["revision"]
                    ),
                    "authorization_storage_present": (
                        snapshot is not None
                    ),
                    "authorization_count": len(records),
                    "authorization_state_counts": counts,
                    "decision": decision,
                    "reason": (
                        "explicit_review_required"
                    ),
                })
                return result
        except Exception:
            result["reason"] = (
                "interrupted_recovery_diagnosis_failed"
            )
            return result

    @fs._synchronized_quarantine
    def revoke_interrupted_authorization(
        self,
        action_id,
        expected_plan_id,
        expected_transaction_id,
        *,
        confirmed=False,
    ):
        """Revoke an exact interrupted recovery authorization.
        Trusted backend only.
        Never retries recovery.
        Never discards the interrupted action.
        Never modifies transaction journal records.
        """
        result = {
            "success": False,
            "action_id": None,
            "revocation_attempted": False,
            "authorization_revoked": False,
            "execution_authorized": False,
            "automatic_retry_allowed": False,
            "discard_authorized": False,
            "manual_review_required": True,
            "reason": "revocation_blocked",
        }
        if not bridge._valid_action_id(
            action_id
        ):
            result["reason"] = (
                "invalid_action_identifier"
            )
            return result
        result["action_id"] = action_id
        if confirmed is not True:
            result["reason"] = (
                "explicit_confirmation_required"
            )
            return result
        if not _valid_hex(
            expected_plan_id,
            64,
        ) or not _valid_hex(
            expected_transaction_id,
            32,
        ):
            result["reason"] = (
                "invalid_recovery_binding"
            )
            return result
        try:
            with journal._JOURNAL_LOCK:
                diagnosis = (
                    self.diagnose_interrupted_recovery(
                        action_id
                    )
                )
                if diagnosis.get(
                    "success"
                ) is not True:
                    result["reason"] = (
                        "diagnosis_failed"
                    )
                    return result
                if (
                    diagnosis.get("action_id")
                    != action_id
                    or diagnosis.get("plan_id")
                    != expected_plan_id
                    or diagnosis.get("transaction_id")
                    != expected_transaction_id
                ):
                    result["reason"] = (
                        "recovery_binding_mismatch"
                    )
                    return result
                if diagnosis.get(
                    "decision"
                ) != "ACTIVE_AUTHORIZATION":
                    result["reason"] = (
                        "no_revocable_authorization"
                    )
                    return result
                snapshot = _read_authorizations(
                    expected_transaction_id
                )
                if (
                    snapshot is None
                    or snapshot[
                        "clock_rollback_detected"
                    ]
                ):
                    result["reason"] = (
                        "authorization_storage_unavailable"
                    )
                    return result
                active = [
                    record
                    for record in snapshot["records"]
                    if record["state"] in ACTIVE_STATES
                ]
                if len(active) != 1:
                    result["reason"] = (
                        "invalid_active_authorization_count"
                    )
                    return result
                record = active[0]
                if (
                    record["plan_id"]
                    != expected_plan_id
                    or record["transaction_id"]
                    != expected_transaction_id
                ):
                    result["reason"] = (
                        "authorization_binding_mismatch"
                    )
                    return result
                identifier = record[
                    "authorization_id"
                ]
                current = (
                    self.diagnose_interrupted_recovery(
                        action_id
                    )
                )
                if current != diagnosis:
                    result["reason"] = (
                        "diagnosis_changed"
                    )
                    return result
                if _read_authorizations(
                    expected_transaction_id
                ) != snapshot:
                    result["reason"] = (
                        "authorization_state_changed"
                    )
                    return result
                manager = (
                    authorization
                    .RecoveryAuthorizationManager()
                )
                if self._permissions.get_action_status(
                    action_id
                ) != "interrupted":
                    result["reason"] = (
                        "action_state_changed"
                    )
                    return result
                if (
                    self.diagnose_interrupted_recovery(
                        action_id
                    ) != diagnosis
                    or _read_authorizations(
                        expected_transaction_id
                    ) != snapshot
                ):
                    result["reason"] = (
                        "revocation_precondition_changed"
                    )
                    return result
                result[
                    "revocation_attempted"
                ] = True
                revoked = manager.revoke_authorization(
                    identifier,
                    expected_plan_id,
                    expected_transaction_id,
                )
                # Until readback, the committed outcome
                # may be unknown.
                result[
                    "authorization_revoked"
                ] = None
                after = _read_authorizations(
                    expected_transaction_id
                )
                if after is None:
                    result["reason"] = (
                        "revocation_outcome_unknown"
                    )
                    return result
                matching = [
                    item
                    for item in after["records"]
                    if item["authorization_id"]
                    == identifier
                ]
                if len(matching) != 1:
                    result["reason"] = (
                        "revocation_outcome_unknown"
                    )
                    return result
                final_record = matching[0]
                if (
                    final_record["plan_id"]
                    != expected_plan_id
                    or final_record["transaction_id"]
                    != expected_transaction_id
                ):
                    result["reason"] = (
                        "revocation_binding_changed"
                    )
                    return result
                result[
                    "authorization_revoked"
                ] = (
                    final_record["state"]
                    == "CANCELLED"
                )
                if (
                    revoked is not True
                    or final_record["state"]
                    != "CANCELLED"
                ):
                    result["reason"] = (
                        "revocation_not_confirmed"
                    )
                    return result
                if (
                    after["clock_rollback_detected"]
                    or any(
                        item["state"] in ACTIVE_STATES
                        for item in after["records"]
                    )
                ):
                    result["reason"] = (
                        "authorization_review_required"
                    )
                    return result
                final_diagnosis = (
                    self.diagnose_interrupted_recovery(
                        action_id
                    )
                )
                if (
                    final_diagnosis.get("success")
                    is not True
                    or final_diagnosis.get("plan_id")
                    != expected_plan_id
                    or final_diagnosis.get(
                        "transaction_id"
                    ) != expected_transaction_id
                    or final_diagnosis.get(
                        "transaction_state"
                    ) != diagnosis.get(
                        "transaction_state"
                    )
                    or final_diagnosis.get(
                        "transaction_revision"
                    ) != diagnosis.get(
                        "transaction_revision"
                    )
                    or final_diagnosis.get("decision")
                    not in {
                        "INACTIVE_AUTHORIZATION",
                        "TERMINAL_STATE_REVIEW",
                        "EXECUTION_OUTCOME_REVIEW",
                    }
                    or _read_authorizations(
                        expected_transaction_id
                    ) != after
                    or self._permissions.get_action_status(
                        action_id
                    ) != "interrupted"
                ):
                    result["reason"] = (
                        "post_revocation_review_required"
                    )
                    return result
                result.update({
                    "success": True,
                    "plan_id": expected_plan_id,
                    "transaction_id": (
                        expected_transaction_id
                    ),
                    "authorization_revoked": True,
                    "decision": final_diagnosis[
                        "decision"
                    ],
                    "reason": (
                        "revoked_action_remains_interrupted"
                    ),
                })
                return result
        except Exception:
            if result["revocation_attempted"]:
                if result[
                    "authorization_revoked"
                ] is not True:
                    result[
                        "authorization_revoked"
                    ] = None
            result["reason"] = (
                "interrupted_revocation_requires_review"
            )
            return result

