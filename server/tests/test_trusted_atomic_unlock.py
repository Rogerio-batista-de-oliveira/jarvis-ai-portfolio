
import json
import sqlite3
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from permissions import recovery_unlock_storage as storage
from system_tools import interrupted_unlock_service as service
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
REVISION = 3
class TrustedAtomicUnlockTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory(
            prefix="jarvis_atomic_unlock_"
        )
        self.addCleanup(
            self.temporary.cleanup
        )
        self.database = (
            Path(self.temporary.name)
            / "permissions.sqlite3"
        )
        self.manager = Mock(
            spec=service.PermissionManager
        )
        self.manager._connect.side_effect = (
            self.connect
        )
        self.unlock = (
            service.InterruptedUnlockService(
                self.manager
            )
        )
        self.row = {
            "action_id": ACTION,
            "tool_name":
                storage.bridge.RECOVERY_ACTION,
            "arguments": json.dumps({
                "bridge_version":
                    storage.bridge.BRIDGE_VERSION,
                "plan_id": PLAN,
                "transaction_id": TRANSACTION,
                "plan": {
                    "plan_id": PLAN,
                    "transaction_id": TRANSACTION,
                    "actionable": True,
                    "expected_revision": 1,
                    "target_state": "COMPLETED",
                },
            }),
            "description": "Synthetic recovery",
            "created_at": "2026-01-01T00:00:00+00:00",
            "claimed_at": "2026-01-01T00:00:01+00:00",
            "status": "interrupted",
        }
        connection = self.connect()
        try:
            connection.execute("""
                CREATE TABLE pending_actions (
                    action_id TEXT PRIMARY KEY,
                    tool_name TEXT NOT NULL,
                    arguments TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    claimed_at TEXT,
                    status TEXT NOT NULL
                )
            """)
            connection.execute(
                """
                INSERT INTO pending_actions
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                tuple(
                    self.row[field]
                    for field in storage.ROW_FIELDS
                ),
            )
            connection.commit()
        finally:
            connection.close()
        self.assessment = {
            "success": True,
            "eligible": True,
            "trusted_verifier_used": True,
            "action_id": ACTION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "transaction_revision": REVISION,
            "transaction_state": "COMPLETED",
            "read_only": True,
            "execution_authorized": False,
            "discard_authorized": False,
            "automatic_retry_allowed": False,
        }
        self.record = {
            "transaction_id": TRANSACTION,
            "version": 2,
            "state": "COMPLETED",
            "revision": REVISION,
        }
        self.snapshot = {
            "records": [],
            "clock_rollback_detected": False,
        }
        self.assess = self.install_patch(
            self.unlock,
            "assess_unlock",
            side_effect=lambda *a, **k:
                deepcopy(self.assessment),
        )
        self.load_record = self.install_patch(
            service.journal,
            "load_transaction",
            side_effect=lambda *a:
                deepcopy(self.record),
        )
        self.metadata = self.install_patch(
            service.fs,
            "_load_validated_quarantine_metadata",
            return_value={},
        )
        self.auth = self.install_patch(
            service.recovery,
            "_read_authorizations",
            side_effect=lambda *a:
                deepcopy(self.snapshot),
        )
        self.install_patch(
            storage.bridge.planner,
            "verify_plan_integrity",
            return_value=True,
        )
    def install_patch(self, obj, name, **kwargs):
        patcher = patch.object(
            obj,
            name,
            **kwargs,
        )
        mocked = patcher.start()
        self.addCleanup(
            patcher.stop
        )
        return mocked
    def connect(self):
        connection = sqlite3.connect(
            self.database
        )
        connection.row_factory = sqlite3.Row
        return connection
    def invoke(self, **overrides):
        arguments = {
            "action_id": ACTION,
            "expected_plan_id": PLAN,
            "expected_transaction_id": TRANSACTION,
            "expected_revision": REVISION,
            "confirmed": True,
        }
        arguments.update(overrides)
        result = (
            self.unlock.resolve_interrupted_action(
                **arguments
            )
        )
        self.assertIs(
            result["execution_authorized"],
            False,
        )
        self.assertIs(
            result["automatic_retry_allowed"],
            False,
        )
        return result
    def current_row(self):
        connection = self.connect()
        try:
            return storage._read_row(
                connection,
                ACTION,
            )
        finally:
            connection.close()
    def audit_count(self):
        connection = self.connect()
        try:
            exists = connection.execute(
                """
                SELECT COUNT(*)
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'recovery_unlock_audit'
                """
            ).fetchone()[0]
            if not exists:
                return 0
            return connection.execute(
                "SELECT COUNT(*) FROM recovery_unlock_audit"
            ).fetchone()[0]
        finally:
            connection.close()
    def assert_blocked(self, result):
        self.assertIs(
            result["success"],
            False,
        )
        self.assertIs(
            result["resolved"],
            False,
        )
        self.assertIs(
            result["manual_review_required"],
            True,
        )
        self.assertIsNotNone(
            self.current_row()
        )
        self.assertEqual(
            self.audit_count(),
            0,
        )
    def test_01_success(self):
        result = self.invoke()
        self.assertIs(
            result["success"],
            True,
            result,
        )
        self.assertIs(
            result["committed"],
            True,
        )
        self.assertIsNone(
            self.current_row()
        )
        self.assertEqual(
            self.audit_count(),
            1,
        )
        self.assertEqual(
            self.assess.call_count,
            2,
        )
    def test_02_confirmation_required(self):
        for value in (False, None, 1, "true"):
            self.assert_blocked(
                self.invoke(confirmed=value)
            )
        self.manager._connect.assert_not_called()
        self.assess.assert_not_called()
    def test_03_invalid_binding(self):
        for arguments in (
            {"action_id": "invalid"},
            {"expected_plan_id": "invalid"},
            {"expected_transaction_id": "invalid"},
            {"expected_revision": True},
            {"expected_revision": -1},
            {"expected_revision": 2**63},
        ):
            self.assert_blocked(
                self.invoke(**arguments)
            )
        self.assess.assert_not_called()
    def test_04_initial_verification_rejected(self):
        self.assessment["eligible"] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_05_untrusted_verification_rejected(self):
        self.assessment[
            "trusted_verifier_used"
        ] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_06_changed_verification(self):
        changed = deepcopy(
            self.assessment
        )
        changed["eligible"] = False
        self.assess.side_effect = [
            deepcopy(self.assessment),
            changed,
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_07_changed_action_snapshot(self):
        calls = 0
        def assess(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                connection = self.connect()
                try:
                    connection.execute(
                        """
                        UPDATE pending_actions
                        SET description = 'changed'
                        WHERE action_id = ?
                        """,
                        (ACTION,),
                    )
                    connection.commit()
                finally:
                    connection.close()
            return deepcopy(
                self.assessment
            )
        self.assess.side_effect = assess
        self.assert_blocked(
            self.invoke()
        )
    def test_08_active_authorization(self):
        self.snapshot["records"] = [
            {"state": "APPROVED"}
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_09_changed_journal(self):
        changed = deepcopy(
            self.record
        )
        changed["revision"] += 1
        self.load_record.side_effect = [
            deepcopy(self.record),
            changed,
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_10_duplicate_resolution(self):
        self.assertTrue(
            self.invoke()["success"]
        )
        second = self.invoke()
        self.assertIs(
            second["success"],
            False,
        )
        self.assertEqual(
            self.audit_count(),
            1,
        )
    def test_11_atomic_rollback(self):
        connection = self.connect()
        try:
            connection.execute("""
                CREATE TRIGGER reject_resolution
                BEFORE DELETE ON pending_actions
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'synthetic rollback'
                    );
                END
            """)
            connection.commit()
        finally:
            connection.close()
        result = self.invoke()
        self.assert_blocked(result)
        self.assertIs(
            result["committed"],
            False,
        )
        self.assertEqual(
            self.current_row(),
            self.row,
        )
    def test_12_uncertain_commit(self):
        with patch.object(
            storage,
            "_commit_verified_resolution",
            side_effect=RuntimeError(
                "synthetic uncertain outcome"
            ),
        ):
            result = self.invoke()
        self.assert_blocked(result)
        self.assertIsNone(
            result["committed"]
        )
if __name__ == "__main__":
    unittest.main()
