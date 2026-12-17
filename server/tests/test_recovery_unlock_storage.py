
import json
import sqlite3
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from permissions import recovery_unlock_storage as storage
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
class RecoveryUnlockStorageTests(
    unittest.TestCase
):
    def setUp(self):
        self.temporary = TemporaryDirectory(
            prefix="jarvis_unlock_storage_"
        )
        self.addCleanup(
            self.temporary.cleanup
        )
        self.database = (
            Path(self.temporary.name)
            / "permissions.sqlite3"
        )
        self.connection = sqlite3.connect(
            self.database
        )
        self.addCleanup(
            self.connection.close
        )
        self.connection.execute("""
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
        self.plan = {
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "actionable": True,
            "expected_revision": 1,
            "target_state": "COMPLETED",
        }
        self.row = {
            "action_id": ACTION,
            "tool_name": storage.bridge.RECOVERY_ACTION,
            "arguments": json.dumps({
                "bridge_version": storage.bridge.BRIDGE_VERSION,
                "plan_id": PLAN,
                "transaction_id": TRANSACTION,
                "plan": self.plan,
            }),
            "description": "Synthetic recovery",
            "created_at": "2026-01-01T00:00:00+00:00",
            "claimed_at": "2026-01-01T00:00:01+00:00",
            "status": "interrupted",
        }
        self.connection.execute(
            """
            INSERT INTO pending_actions
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(
                self.row[field]
                for field in storage.ROW_FIELDS
            ),
        )
        self.connection.commit()
        self.integrity = patch.object(
            storage.bridge.planner,
            "verify_plan_integrity",
            return_value=True,
        )
        self.verify = self.integrity.start()
        self.addCleanup(
            self.integrity.stop
        )
    def invoke(self, **overrides):
        arguments = {
            "action_id": ACTION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "transaction_revision": 3,
            "transaction_state": "COMPLETED",
        }
        arguments.update(overrides)
        result = storage._commit_verified_resolution(
            self.connection,
            deepcopy(self.row),
            **arguments,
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
    def assert_blocked(self, result):
        self.assertIs(
            result["success"],
            False,
        )
        self.assertIs(
            result["committed"],
            False,
        )
    def assert_preserved(self):
        self.assertIsNotNone(
            storage._read_row(
                self.connection,
                ACTION,
            )
        )
    def test_01_atomic_success(self):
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
            storage._read_row(
                self.connection,
                ACTION,
            )
        )
        audit = self.connection.execute(
            """
            SELECT
                action_id,
                plan_id,
                transaction_id,
                transaction_revision,
                transaction_state,
                action_sha256
            FROM recovery_unlock_audit
            """
        ).fetchone()
        self.assertEqual(
            audit,
            (
                ACTION,
                PLAN,
                TRANSACTION,
                3,
                "COMPLETED",
                storage._fingerprint(self.row),
            ),
        )
    def test_02_duplicate_resolution_blocked(self):
        self.assertTrue(
            self.invoke()["success"]
        )
        self.assert_blocked(
            self.invoke()
        )
        count = self.connection.execute(
            "SELECT COUNT(*) FROM recovery_unlock_audit"
        ).fetchone()[0]
        self.assertEqual(count, 1)
    def test_03_invalid_action_id(self):
        self.assert_blocked(
            self.invoke(action_id="invalid")
        )
        self.assert_preserved()
    def test_04_invalid_plan_id(self):
        self.assert_blocked(
            self.invoke(plan_id="invalid")
        )
        self.assert_preserved()
    def test_05_invalid_transaction_id(self):
        self.assert_blocked(
            self.invoke(transaction_id="invalid")
        )
        self.assert_preserved()
    def test_06_invalid_revision(self):
        for value in (
            True,
            -1,
            "3",
            None,
            2**63,
        ):
            self.assert_blocked(
                self.invoke(
                    transaction_revision=value
                )
            )
        self.assert_preserved()
    def test_07_nonterminal_blocked(self):
        self.assert_blocked(
            self.invoke(
                transaction_state="FILE_MOVED"
            )
        )
        self.assert_preserved()
    def test_08_wrong_plan_binding(self):
        self.assert_blocked(
            self.invoke(plan_id="c" * 64)
        )
        self.assert_preserved()
    def test_09_wrong_transaction_binding(self):
        self.assert_blocked(
            self.invoke(transaction_id="d" * 32)
        )
        self.assert_preserved()
    def test_10_changed_description(self):
        self.connection.execute(
            """
            UPDATE pending_actions
            SET description = 'changed'
            WHERE action_id = ?
            """,
            (ACTION,),
        )
        self.connection.commit()
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
    def test_11_changed_status(self):
        self.connection.execute(
            """
            UPDATE pending_actions
            SET status = 'executing'
            WHERE action_id = ?
            """,
            (ACTION,),
        )
        self.connection.commit()
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
    def test_12_wrong_tool(self):
        self.row["tool_name"] = "delete_path"
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
    def test_13_invalid_plan_integrity(self):
        self.verify.return_value = False
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
    def test_14_audit_failure_rolls_back(self):
        storage._ensure_audit_table(
            self.connection
        )
        self.connection.execute("""
            CREATE TRIGGER reject_audit
            BEFORE INSERT ON recovery_unlock_audit
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'synthetic audit failure'
                );
            END
        """)
        self.connection.commit()
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM recovery_unlock_audit"
            ).fetchone()[0],
            0,
        )
    def test_15_delete_failure_rolls_back_audit(self):
        storage._ensure_audit_table(
            self.connection
        )
        self.connection.execute("""
            CREATE TRIGGER reject_delete
            BEFORE DELETE ON pending_actions
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'synthetic delete failure'
                );
            END
        """)
        self.connection.commit()
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
        self.assertEqual(
            self.connection.execute(
                "SELECT COUNT(*) FROM recovery_unlock_audit"
            ).fetchone()[0],
            0,
        )
    def test_16_existing_transaction_preserved(self):
        self.connection.execute(
            "BEGIN IMMEDIATE"
        )
        self.assert_blocked(
            self.invoke()
        )
        self.assertTrue(
            self.connection.in_transaction
        )
        self.connection.rollback()
        self.assert_preserved()
    def test_17_persistent_audit(self):
        self.assertTrue(
            self.invoke()["success"]
        )
        reopened = sqlite3.connect(
            self.database
        )
        try:
            self.assertIsNone(
                storage._read_row(
                    reopened,
                    ACTION,
                )
            )
            self.assertEqual(
                reopened.execute(
                    "SELECT COUNT(*) FROM recovery_unlock_audit"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                reopened.execute(
                    "PRAGMA integrity_check"
                ).fetchone()[0],
                "ok",
            )
        finally:
            reopened.close()
    def test_18_target_state_mismatch(self):
        self.assert_blocked(
            self.invoke(
                transaction_state="ROLLED_BACK"
            )
        )
        self.assert_preserved()
    def test_19_duplicate_json_keys(self):
        self.row["arguments"] = (
            '{"plan_id":"a","plan_id":"b"}'
        )
        self.assert_blocked(
            self.invoke()
        )
        self.assert_preserved()
    def test_20_unrelated_action_preserved(self):
        other = deepcopy(self.row)
        other["action_id"] = (
            "87654321-4321-4321-8321-cba987654321"
        )
        self.connection.execute(
            """
            INSERT INTO pending_actions
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            tuple(
                other[field]
                for field in storage.ROW_FIELDS
            ),
        )
        self.connection.commit()
        self.assertTrue(
            self.invoke()["success"]
        )
        self.assertEqual(
            storage._read_row(
                self.connection,
                other["action_id"],
            ),
            other,
        )
if __name__ == "__main__":
    unittest.main()
