"""Permanent interrupted recovery security tests."""
import copy
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4
from system_tools import interrupted_recovery as ir
TRANSACTION_ID = "a" * 32
PLAN_ID = "b" * 64
OTHER_PLAN_ID = "c" * 64
AUTHORIZATION_ID = "d" * 64
class InterruptedRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = (
            self.root
            / "authorization_test.sqlite3"
        )
        self.action_id = str(uuid4())
        self.manager = Mock(
            spec=ir.PermissionManager
        )
        self.resolver = (
            ir.InterruptedRecoveryResolver(
                self.manager
            )
        )
        self.transaction = {
            "transaction_id": TRANSACTION_ID,
            "operation": "delete",
            "source": "synthetic-source",
            "destination": "synthetic-destination",
            "identity": {
                "device": 1,
                "inode": 2,
                "type": "file",
            },
            "version": 2,
            "revision": 3,
            "state": "FILE_MOVED",
        }
        self.plan = {
            "transaction_id": TRANSACTION_ID,
            "plan_id": PLAN_ID,
            "operation": "delete",
            "source": "synthetic-source",
            "destination": "synthetic-destination",
            "identity": copy.deepcopy(
                self.transaction["identity"]
            ),
            "transaction_version": 2,
            "expected_revision": 2,
        }
        self.row = {
            "action_id": self.action_id,
            "tool_name": ir.bridge.RECOVERY_ACTION,
            "arguments": {},
            "description": "Synthetic private action",
            "created_at": "2026-01-01T00:00:00+00:00",
            "claimed_at": "2026-01-01T00:00:01+00:00",
            "status": "interrupted",
        }
        self.manager.get_action_status.return_value = (
            "interrupted"
        )
        self.manager.list_interrupted_actions.return_value = [
            self.row
        ]
        storage = patch.object(
            ir.authorization,
            "_validate_database_storage",
            return_value=self.database,
        )
        storage.start()
        self.addCleanup(storage.stop)
        clock = patch.object(
            ir.authorization,
            "_now",
            return_value=5000,
        )
        clock.start()
        self.addCleanup(clock.stop)
    def record(
        self,
        state="PENDING",
        **changes,
    ):
        result = {
            "authorization_id": AUTHORIZATION_ID,
            "plan_id": PLAN_ID,
            "transaction_id": TRANSACTION_ID,
            "state": state,
            "created_at": 1000,
            "updated_at": 2000,
            "expires_at": 10000,
            "approved_at": None,
            "consumed_at": None,
        }
        if state in ("APPROVED", "CONSUMED"):
            result["approved_at"] = 1500
        if state == "CONSUMED":
            result["consumed_at"] = 1800
        result.update(changes)
        return result
    def snapshot(
        self,
        *records,
        rollback=False,
    ):
        return {
            "records": list(records),
            "clock_rollback_detected": rollback,
        }
    def validate(self, record):
        ir._validate_authorization_record(
            record,
            TRANSACTION_ID,
        )
    def classify(
        self,
        snapshot,
        state="FILE_MOVED",
    ):
        transaction = dict(
            self.transaction,
            state=state,
        )
        return ir._classify(
            transaction,
            snapshot,
            PLAN_ID,
        )
    def create_database(
        self,
        version=2,
        maximum=3000,
    ):
        with closing(
            sqlite3.connect(self.database)
        ) as connection, connection:
            connection.execute(
                f"PRAGMA user_version = {int(version)}"
            )
            connection.execute("""
                CREATE TABLE recovery_clock_guard (
                    singleton INTEGER,
                    max_observed_at INTEGER,
                    rollback_count INTEGER
                )
            """)
            connection.execute("""
                INSERT INTO recovery_clock_guard
                VALUES (1, ?, 0)
            """, (maximum,))
            connection.execute("""
                CREATE TABLE recovery_authorizations (
                    authorization_id TEXT,
                    plan_id TEXT,
                    transaction_id TEXT,
                    state TEXT,
                    created_at INTEGER,
                    expires_at INTEGER,
                    updated_at INTEGER,
                    approved_at INTEGER,
                    consumed_at INTEGER
                )
            """)
    def insert_record(self, record):
        fields = (
            "authorization_id",
            "plan_id",
            "transaction_id",
            "state",
            "created_at",
            "expires_at",
            "updated_at",
            "approved_at",
            "consumed_at",
        )
        with closing(
            sqlite3.connect(self.database)
        ) as connection, connection:
            connection.execute("""
                INSERT INTO recovery_authorizations
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, tuple(
                record[field]
                for field in fields
            ))
    def diagnose(
        self,
        snapshot=None,
        journal_records=None,
    ):
        journal_records = (
            journal_records
            if journal_records is not None
            else [
                self.transaction,
                self.transaction,
            ]
        )
        with (
            patch.object(
                ir.bridge,
                "_validate_action",
                return_value=self.plan,
            ),
            patch.object(
                ir.journal,
                "load_transaction",
                side_effect=journal_records,
            ),
            patch.object(
                ir,
                "_read_authorizations",
                return_value=snapshot,
            ),
        ):
            return (
                self.resolver
                .diagnose_interrupted_recovery(
                    self.action_id
                )
            )
    def assert_safe(self, result):
        self.assertIs(
            result["read_only"],
            True,
        )
        for field in (
            "execution_authorized",
            "automatic_retry_allowed",
            "discard_authorized",
        ):
            self.assertIs(
                result[field],
                False,
            )
        self.assertIs(
            result["manual_review_required"],
            True,
        )
    # -----------------------------------------
    # Identifier and record validation: 15
    # -----------------------------------------
    def test_01_valid_hex(self):
        self.assertTrue(
            ir._valid_hex(PLAN_ID, 64)
        )
    def test_02_invalid_hex_types(self):
        for value in (
            None, True, 123, b"a", [], {}
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    ir._valid_hex(value, 64)
                )
    def test_03_invalid_hex_format(self):
        for value in (
            "A" * 64,
            "g" * 64,
            "a" * 63,
            "a" * 65,
            "a" * 63 + "\n",
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    ir._valid_hex(value, 64)
                )
    def test_04_valid_pending(self):
        self.validate(self.record())
    def test_05_valid_approved(self):
        self.validate(
            self.record("APPROVED")
        )
    def test_06_valid_consumed(self):
        self.validate(
            self.record("CONSUMED")
        )
    def test_07_valid_inactive(self):
        for state in (
            "CANCELLED",
            "EXPIRED",
        ):
            self.validate(
                self.record(state)
            )
    def test_08_invalid_record_type(self):
        for value in (
            None, [], "record", 123
        ):
            with self.assertRaises(ValueError):
                self.validate(value)
    def test_09_invalid_authorization_id(self):
        with self.assertRaises(ValueError):
            self.validate(
                self.record(
                    authorization_id="invalid"
                )
            )
    def test_10_invalid_plan_id(self):
        with self.assertRaises(ValueError):
            self.validate(
                self.record(
                    plan_id="invalid"
                )
            )
    def test_11_transaction_mismatch(self):
        with self.assertRaises(ValueError):
            self.validate(
                self.record(
                    transaction_id="f" * 32
                )
            )
    def test_12_invalid_state(self):
        with self.assertRaises(ValueError):
            self.validate(
                self.record("UNKNOWN")
            )
    def test_13_invalid_timestamps(self):
        for field in (
            "created_at",
            "updated_at",
            "expires_at",
        ):
            for value in (
                -1, True, "1000", None
            ):
                with self.subTest(
                    field=field,
                    value=value,
                ):
                    with self.assertRaises(
                        ValueError
                    ):
                        self.validate(
                            self.record(
                                **{field: value}
                            )
                        )
    def test_14_invalid_timeline(self):
        for changes in (
            {"updated_at": 999},
            {"expires_at": 1000},
            {"expires_at": 999},
        ):
            with self.assertRaises(ValueError):
                self.validate(
                    self.record(**changes)
                )
    def test_15_invalid_approval_consumption(self):
        cases = [
            self.record(
                "APPROVED",
                approved_at=None,
            ),
            self.record(
                "CONSUMED",
                consumed_at=None,
            ),
            self.record(
                "CONSUMED",
                consumed_at=1400,
            ),
            self.record(
                "PENDING",
                approved_at=1500,
            ),
            self.record(
                "CANCELLED",
                consumed_at=1800,
            ),
            self.record(
                "APPROVED",
                approved_at=999,
            ),
            self.record(
                "APPROVED",
                approved_at=2001,
            ),
        ]
        for record in cases:
            with self.assertRaises(ValueError):
                self.validate(record)
    # -----------------------------------------
    # Classification: 10
    # -----------------------------------------
    def test_16_missing_storage(self):
        self.assertEqual(
            self.classify(None),
            "AUTHORIZATION_STORAGE_MISSING",
        )
    def test_17_clock_rollback(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    rollback=True
                )
            ),
            "MANUAL_REVIEW",
        )
    def test_18_pending_authorization(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    self.record()
                )
            ),
            "ACTIVE_AUTHORIZATION",
        )
    def test_19_approved_authorization(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    self.record("APPROVED")
                )
            ),
            "ACTIVE_AUTHORIZATION",
        )
    def test_20_other_active_plan(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    self.record(
                        plan_id=OTHER_PLAN_ID
                    )
                )
            ),
            "MANUAL_REVIEW",
        )
    def test_21_terminal_transaction(self):
        for state in (
            "COMPLETED",
            "ROLLED_BACK",
        ):
            self.assertEqual(
                self.classify(
                    self.snapshot(),
                    state=state,
                ),
                "TERMINAL_STATE_REVIEW",
            )
    def test_22_consumed_authorization(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    self.record("CONSUMED")
                )
            ),
            "EXECUTION_OUTCOME_REVIEW",
        )
    def test_23_inactive_authorization(self):
        for state in (
            "CANCELLED",
            "EXPIRED",
        ):
            self.assertEqual(
                self.classify(
                    self.snapshot(
                        self.record(state)
                    )
                ),
                "INACTIVE_AUTHORIZATION",
            )
    def test_24_unrelated_history(self):
        self.assertEqual(
            self.classify(
                self.snapshot(
                    self.record(
                        "CONSUMED",
                        plan_id=OTHER_PLAN_ID,
                    )
                )
            ),
            "MANUAL_REVIEW",
        )
    def test_25_no_authorization(self):
        self.assertEqual(
            self.classify(
                self.snapshot()
            ),
            "NO_AUTHORIZATION",
        )
    # -----------------------------------------
    # SQLite persistence and read-only: 8
    # -----------------------------------------
    def test_26_missing_database_not_created(self):
        self.assertIsNone(
            ir._read_authorizations(
                TRANSACTION_ID
            )
        )
        self.assertFalse(
            self.database.exists()
        )
    def test_27_invalid_transaction_identifier(self):
        with self.assertRaises(ValueError):
            ir._read_authorizations(
                "invalid"
            )
        self.assertFalse(
            self.database.exists()
        )
    def test_28_read_only_database(self):
        self.create_database()
        self.insert_record(
            self.record()
        )
        before = self.database.read_bytes()
        result = ir._read_authorizations(
            TRANSACTION_ID
        )
        self.assertEqual(
            result["records"],
            [self.record()],
        )
        self.assertFalse(
            result["clock_rollback_detected"]
        )
        self.assertEqual(
            self.database.read_bytes(),
            before,
        )
    def test_29_unsupported_schema(self):
        self.create_database(version=1)
        before = self.database.read_bytes()
        with self.assertRaises(RuntimeError):
            ir._read_authorizations(
                TRANSACTION_ID
            )
        self.assertEqual(
            self.database.read_bytes(),
            before,
        )
    def test_30_persistent_clock_rollback(self):
        self.create_database(
            maximum=6000
        )
        self.insert_record(
            self.record("APPROVED")
        )
        before = self.database.read_bytes()
        result = ir._read_authorizations(
            TRANSACTION_ID
        )
        self.assertTrue(
            result["clock_rollback_detected"]
        )
        self.assertEqual(
            result["records"][0]["state"],
            "APPROVED",
        )
        self.assertEqual(
            self.database.read_bytes(),
            before,
        )
    def test_31_multiple_active_records(self):
        self.create_database()
        self.insert_record(
            self.record()
        )
        self.insert_record(
            self.record(
                "APPROVED",
                authorization_id="e" * 64,
            )
        )
        with self.assertRaises(RuntimeError):
            ir._read_authorizations(
                TRANSACTION_ID
            )
    def test_32_inventory_limit(self):
        self.create_database()
        for index in range(3):
            self.insert_record(
                self.record(
                    "CANCELLED",
                    authorization_id=(
                        f"{index:064x}"
                    ),
                )
            )
        with patch.object(
            ir,
            "MAX_AUTHORIZATION_RECORDS",
            2,
        ):
            with self.assertRaises(RuntimeError):
                ir._read_authorizations(
                    TRANSACTION_ID
                )
    def test_33_invalid_clock_guard(self):
        self.create_database()
        with closing(
            sqlite3.connect(self.database)
        ) as connection, connection:
            connection.execute("""
                DELETE FROM recovery_clock_guard
            """)
        with self.assertRaises(RuntimeError):
            ir._read_authorizations(
                TRANSACTION_ID
            )
    # -----------------------------------------
    # Diagnostic integration: 7
    # -----------------------------------------
    def test_34_invalid_manager(self):
        with self.assertRaises(TypeError):
            ir.InterruptedRecoveryResolver(
                object()
            )
    def test_35_invalid_action_identifier(self):
        result = (
            self.resolver
            .diagnose_interrupted_recovery(
                "invalid"
            )
        )
        self.assertFalse(result["success"])
        self.assertEqual(
            result["reason"],
            "invalid_action_identifier",
        )
        self.manager.get_action_status.assert_not_called()
        self.assert_safe(result)
    def test_36_noninterrupted_action(self):
        for state in (
            None,
            "pending",
            "executing",
        ):
            self.manager.get_action_status.return_value = (
                state
            )
            result = self.diagnose()
            self.assertFalse(
                result["success"]
            )
            self.assertEqual(
                result["reason"],
                "interrupted_action_not_found",
            )
            self.assert_safe(result)
    def test_37_ordinary_action_rejected(self):
        self.row["tool_name"] = "delete_path"
        result = self.diagnose()
        self.assertFalse(
            result["success"]
        )
        self.assertEqual(
            result["reason"],
            "not_recovery_action",
        )
        self.assert_safe(result)
    def test_38_valid_diagnosis_is_read_only(self):
        result = self.diagnose(
            self.snapshot(
                self.record("CONSUMED")
            )
        )
        self.assertTrue(
            result["success"]
        )
        self.assertEqual(
            result["decision"],
            "EXECUTION_OUTCOME_REVIEW",
        )
        self.assertEqual(
            result["authorization_count"],
            1,
        )
        self.assertEqual(
            result["authorization_state_counts"][
                "CONSUMED"
            ],
            1,
        )
        self.assertNotIn(
            AUTHORIZATION_ID,
            str(result),
        )
        self.assertNotIn(
            "Synthetic private action",
            str(result),
        )
        for method in (
            "claim_action",
            "release_action",
            "complete_action",
            "cancel_action",
            "discard_interrupted_action",
            "mark_action_interrupted",
            "create_pending_action",
        ):
            getattr(
                self.manager,
                method,
            ).assert_not_called()
        self.assert_safe(result)
    def test_39_transaction_binding_mismatch(self):
        changed = dict(
            self.transaction,
            destination="different-destination",
        )
        result = self.diagnose(
            self.snapshot(),
            journal_records=[changed],
        )
        self.assertFalse(
            result["success"]
        )
        self.assertEqual(
            result["decision"],
            "MANUAL_REVIEW",
        )
        self.assert_safe(result)
    def test_40_changed_state_fails_closed(self):
        changed = dict(
            self.transaction,
            revision=4,
        )
        result = self.diagnose(
            self.snapshot(),
            journal_records=[
                self.transaction,
                changed,
            ],
        )
        self.assertFalse(
            result["success"]
        )
        self.assertEqual(
            result["reason"],
            "interrupted_recovery_diagnosis_failed",
        )
        self.assert_safe(result)
if __name__ == "__main__":
    unittest.main()
