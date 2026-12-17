
"""Internal atomic persistence primitive for recovery resolution.
This module does not authorize recovery or unlock operations.
Its caller must establish trusted eligibility under the
appropriate security locks before invoking the primitive.
No public API or model tool may invoke it directly.
"""
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from uuid import UUID
from system_tools import recovery_permission_bridge as bridge
UNLOCK_STORAGE_VERSION = 1
TERMINAL_STATES = frozenset({
    "COMPLETED",
    "ROLLED_BACK",
})
ROW_FIELDS = (
    "action_id",
    "tool_name",
    "arguments",
    "description",
    "created_at",
    "claimed_at",
    "status",
)
def _valid_hex(value, length):
    return (
        type(value) is str
        and len(value) == length
        and re.fullmatch(
            r"[0-9a-f]+",
            value,
        ) is not None
    )
def _valid_action_id(value):
    if type(value) is not str:
        return False
    try:
        parsed = UUID(value)
        return (
            parsed.version == 4
            and str(parsed) == value
        )
    except (ValueError, TypeError):
        return False
def _canonical(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
def _fingerprint(value):
    return hashlib.sha256(
        _canonical(value).encode("utf-8")
    ).hexdigest()
def _read_row(connection, action_id):
    cursor = connection.execute(
        """
        SELECT
            action_id,
            tool_name,
            arguments,
            description,
            created_at,
            claimed_at,
            status
        FROM pending_actions
        WHERE action_id COLLATE BINARY = ?
        """,
        (action_id,),
    )
    row = cursor.fetchone()
    if row is None:
        return None
    if cursor.fetchone() is not None:
        raise RuntimeError(
            "duplicate_action_identifier"
        )
    return dict(zip(ROW_FIELDS, row))
def _validate_row(
    row,
    action_id,
    plan_id,
    transaction_id,
    revision,
    terminal_state,
):
    if type(row) is not dict:
        raise ValueError(
            "invalid_action_snapshot"
        )
    if set(row) != set(ROW_FIELDS):
        raise ValueError(
            "invalid_snapshot_fields"
        )
    if (
        row["action_id"] != action_id
        or row["tool_name"] != bridge.RECOVERY_ACTION
        or row["status"] != "interrupted"
    ):
        raise ValueError(
            "invalid_recovery_action"
        )
    for field in ROW_FIELDS:
        if type(row[field]) is not str:
            raise ValueError(
                "invalid_snapshot_value"
            )
    if len(
        row["arguments"].encode("utf-8")
    ) > 1048576:
        raise ValueError(
            "action_snapshot_too_large"
        )
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(
                    "duplicate_argument_key"
                )
            result[key] = value
        return result
    arguments = json.loads(
        row["arguments"],
        object_pairs_hook=unique_pairs,
    )
    if (
        type(arguments) is not dict
        or set(arguments) != {
            "bridge_version",
            "plan_id",
            "transaction_id",
            "plan",
        }
        or type(arguments["bridge_version"]) is not int
        or arguments["bridge_version"] != bridge.BRIDGE_VERSION
        or arguments["plan_id"] != plan_id
        or arguments["transaction_id"] != transaction_id
    ):
        raise ValueError(
            "action_binding_mismatch"
        )
    plan = arguments["plan"]
    if not bridge.planner.verify_plan_integrity(
        plan
    ):
        raise ValueError(
            "invalid_stored_plan"
        )
    if (
        plan["plan_id"] != plan_id
        or plan["transaction_id"] != transaction_id
        or plan["actionable"] is not True
        or plan["target_state"] != terminal_state
        or type(plan["expected_revision"]) is not int
        or revision < plan["expected_revision"]
    ):
        raise ValueError(
            "plan_binding_mismatch"
        )
def _ensure_audit_table(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS recovery_unlock_audit (
            action_id TEXT PRIMARY KEY NOT NULL,
            plan_id TEXT NOT NULL,
            transaction_id TEXT NOT NULL,
            transaction_revision INTEGER NOT NULL
                CHECK(transaction_revision >= 0),
            transaction_state TEXT NOT NULL
                CHECK(transaction_state IN (
                    'COMPLETED',
                    'ROLLED_BACK'
                )),
            action_sha256 TEXT NOT NULL,
            resolved_at TEXT NOT NULL,
            storage_version INTEGER NOT NULL
                CHECK(storage_version = 1)
        )
    """)
def _commit_verified_resolution(
    connection,
    expected_row,
    *,
    action_id,
    plan_id,
    transaction_id,
    transaction_revision,
    transaction_state,
):
    """Private storage operation; not an authorization gate.
    The caller owns the connection and must not have an
    existing transaction. Audit insertion and action
    deletion are committed together.
    """
    result = {
        "success": False,
        "committed": False,
        "execution_authorized": False,
        "automatic_retry_allowed": False,
        "reason": "resolution_blocked",
    }
    if not isinstance(
        connection,
        sqlite3.Connection,
    ):
        return result
    if connection.in_transaction:
        return result
    if (
        not _valid_action_id(action_id)
        or not _valid_hex(plan_id, 64)
        or not _valid_hex(transaction_id, 32)
        or type(transaction_revision) is not int
        or not 0 <= transaction_revision <= 9223372036854775807
        or type(transaction_state) is not str
        or transaction_state not in TERMINAL_STATES
    ):
        return result
    commit_attempted = False
    try:
        _validate_row(
            expected_row,
            action_id,
            plan_id,
            transaction_id,
            transaction_revision,
            transaction_state,
        )
        expected_hash = _fingerprint(
            expected_row
        )
        connection.execute(
            "BEGIN IMMEDIATE"
        )
        current = _read_row(
            connection,
            action_id,
        )
        if current != expected_row:
            raise RuntimeError(
                "action_snapshot_changed"
            )
        _ensure_audit_table(
            connection
        )
        audit = (
            action_id,
            plan_id,
            transaction_id,
            transaction_revision,
            transaction_state,
            expected_hash,
            datetime.now(
                timezone.utc
            ).isoformat(),
            UNLOCK_STORAGE_VERSION,
        )
        connection.execute(
            """
            INSERT INTO recovery_unlock_audit (
                action_id,
                plan_id,
                transaction_id,
                transaction_revision,
                transaction_state,
                action_sha256,
                resolved_at,
                storage_version
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            audit,
        )
        cursor = connection.execute(
            """
            DELETE FROM pending_actions
            WHERE action_id COLLATE BINARY = ?
              AND tool_name COLLATE BINARY = ?
              AND arguments COLLATE BINARY = ?
              AND description COLLATE BINARY = ?
              AND created_at COLLATE BINARY = ?
              AND claimed_at COLLATE BINARY = ?
              AND status COLLATE BINARY = ?
            """,
            tuple(
                expected_row[field]
                for field in ROW_FIELDS
            ),
        )
        if cursor.rowcount != 1:
            raise RuntimeError(
                "conditional_delete_failed"
            )
        if _read_row(
            connection,
            action_id,
        ) is not None:
            raise RuntimeError(
                "action_removal_not_verified"
            )
        saved = connection.execute(
            """
            SELECT
                action_id,
                plan_id,
                transaction_id,
                transaction_revision,
                transaction_state,
                action_sha256,
                resolved_at,
                storage_version
            FROM recovery_unlock_audit
            WHERE action_id COLLATE BINARY = ?
            """,
            (action_id,),
        ).fetchone()
        if saved is None or tuple(saved) != audit:
            raise RuntimeError(
                "audit_verification_failed"
            )
        commit_attempted = True
        connection.commit()
        result.update({
            "success": True,
            "committed": True,
            "action_id": action_id,
            "plan_id": plan_id,
            "transaction_id": transaction_id,
            "transaction_revision": transaction_revision,
            "transaction_state": transaction_state,
            "reason": "resolution_recorded",
        })
        return result
    except Exception:
        if commit_attempted:
            result["committed"] = None
        try:
            if connection.in_transaction:
                connection.rollback()
                result["committed"] = False
        except Exception:
            result["committed"] = None
        result["reason"] = (
            "resolution_requires_review"
        )
        return result
