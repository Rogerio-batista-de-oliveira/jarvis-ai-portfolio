"""Isolated tests for Recovery Authorization Manager V1."""
import copy
import importlib
import shutil
import sqlite3
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import test_recovery_planner as fixture
class RecoveryAuthorizationTests(unittest.TestCase):
    def setUp(self):
        fixture.RecoveryPlannerTests.setUp(self)
        isolated_tools = Path(
            self.fs.__file__
        ).parent
        production_tools = (
            Path(__file__).resolve()
            .parent.parent
            / "system_tools"
        )
        module_name = (
            "system_tools.recovery_authorization"
        )
        shutil.copy2(
            production_tools
            / "recovery_authorization.py",
            isolated_tools
            / "recovery_authorization.py"
        )
        sys.modules.pop(
            module_name,
            None
        )
        package = sys.modules[
            "system_tools"
        ]
        if hasattr(
            package,
            "recovery_authorization"
        ):
            delattr(
                package,
                "recovery_authorization"
            )
        self.auth = importlib.import_module(
            module_name
        )
        self.assertEqual(
            Path(
                self.auth.__file__
            ).resolve(),
            (
                isolated_tools
                / "recovery_authorization.py"
            ).resolve()
        )
        self.assertIs(
            self.auth.fs,
            self.fs
        )
        self.assertIs(
            self.auth.journal,
            self.journal
        )
        self.assertIs(
            self.auth.planner,
            self.planner
        )
        self.database = (
            self.auth._database_path()
        )
        self.assertEqual(
            self.database.parent.resolve(),
            self.fs._get_quarantine_metadata_path()
            .parent.resolve()
        )
        self.assertFalse(
            self.database.exists()
        )
        self.record = (
            fixture.RecoveryPlannerTests
            .prepare_delete(self)
        )
        result = (
            self.planner.create_recovery_plan(
                self.record["transaction_id"]
            )
        )
        self.assertTrue(
            result["success"]
        )
        self.assertTrue(
            result["actionable"]
        )
        self.plan = result["plan"]
        self.manager = (
            self.auth
            .RecoveryAuthorizationManager()
        )
    def issue(self, ttl=300):
        return self.manager.create_authorization(
            self.plan,
            ttl_seconds=ttl
        )
    def approve(self, record):
        return self.manager.approve_authorization(
            record["authorization_id"],
            self.plan
        )
    def consume(self, record, manager=None):
        if manager is None:
            manager = self.manager
        return manager.consume_authorization(
            record["authorization_id"],
            record["plan_id"],
            record["transaction_id"]
        )
    def status(self, record):
        return self.manager.get_authorization(
            record["authorization_id"]
        )["state"]
    def advance_transaction(self):
        self.record = (
            self.journal.transition_transaction(
                self.record["transaction_id"],
                self.record["state"],
                "RECOVERY_REQUIRED"
            )
        )
        result = (
            self.planner.create_recovery_plan(
                self.record["transaction_id"]
            )
        )
        self.assertTrue(
            result["success"]
        )
        self.assertTrue(
            result["actionable"]
        )
        return result["plan"]
    # ======================================
    # CREATION: 5 TESTS
    # ======================================
    def test_create_pending_authorization(self):
        record = self.issue()
        self.assertEqual(
            record["state"],
            "PENDING"
        )
        self.assertEqual(
            record["plan_id"],
            self.plan["plan_id"]
        )
        self.assertEqual(
            record["transaction_id"],
            self.plan["transaction_id"]
        )
        self.assertIsNone(
            record["approved_at"]
        )
        self.assertIsNone(
            record["consumed_at"]
        )
    def test_identifier_format(self):
        record = self.issue()
        self.assertRegex(
            record["authorization_id"],
            r"^[0-9a-f]{64}$"
        )
    def test_unique_identifiers(self):
        first = self.issue()
        self.assertTrue(
            self.manager.cancel_authorization(
                first["authorization_id"]
            )
        )
        second = self.issue()
        self.assertNotEqual(
            first["authorization_id"],
            second["authorization_id"]
        )
    def test_duplicate_active_authorization(self):
        self.issue()
        with self.assertRaises(RuntimeError):
            self.issue()
    def test_invalid_ttl(self):
        for value in (
            None,
            True,
            False,
            0,
            -1,
            29,
            901,
            30.5,
            "300",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.issue(value)
    # ======================================
    # APPROVAL: 6 TESTS
    # ======================================
    def test_explicit_approval(self):
        record = self.issue()
        self.assertIs(
            self.approve(record),
            True
        )
        current = (
            self.manager.get_authorization(
                record["authorization_id"]
            )
        )
        self.assertEqual(
            current["state"],
            "APPROVED"
        )
        self.assertIsNotNone(
            current["approved_at"]
        )
    def test_unknown_authorization_approval(self):
        self.assertIs(
            self.manager.approve_authorization(
                "0" * 64,
                self.plan
            ),
            False
        )
    def test_repeated_approval_rejected(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertFalse(
            self.approve(record)
        )
    def test_modified_plan_approval_rejected(self):
        record = self.issue()
        modified = copy.deepcopy(
            self.plan
        )
        modified["expected_revision"] += 1
        self.assertFalse(
            self.manager.approve_authorization(
                record["authorization_id"],
                modified
            )
        )
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
    def test_stale_plan_approval_rejected(self):
        record = self.issue()
        self.advance_transaction()
        self.assertFalse(
            self.approve(record)
        )
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
    def test_new_plan_cannot_use_old_authorization(self):
        record = self.issue()
        new_plan = self.advance_transaction()
        self.assertNotEqual(
            new_plan["plan_id"],
            record["plan_id"]
        )
        self.assertFalse(
            self.manager.approve_authorization(
                record["authorization_id"],
                new_plan
            )
        )
    # ======================================
    # CONSUMPTION: 6 TESTS
    # ======================================
    def test_pending_consumption_rejected(self):
        record = self.issue()
        self.assertIs(
            self.consume(record),
            False
        )
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
    def test_approved_consumption(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertIs(
            self.consume(record),
            True
        )
        current = (
            self.manager.get_authorization(
                record["authorization_id"]
            )
        )
        self.assertEqual(
            current["state"],
            "CONSUMED"
        )
        self.assertIsNotNone(
            current["consumed_at"]
        )
    def test_consumed_authorization_replay(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.consume(record)
        )
        self.assertFalse(
            self.consume(record)
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    def test_wrong_plan_identifier(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        wrong = (
            "0" * 64
            if record["plan_id"] != "0" * 64
            else "1" * 64
        )
        self.assertFalse(
            self.manager.consume_authorization(
                record["authorization_id"],
                wrong,
                record["transaction_id"]
            )
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_wrong_transaction_identifier(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        wrong = (
            "0" * 32
            if record["transaction_id"] != "0" * 32
            else "1" * 32
        )
        self.assertFalse(
            self.manager.consume_authorization(
                record["authorization_id"],
                record["plan_id"],
                wrong
            )
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_invalid_consumption_arguments(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        arguments = [
            record["authorization_id"],
            record["plan_id"],
            record["transaction_id"],
        ]
        for index in range(3):
            for invalid in (
                None,
                True,
                123,
                "",
                "../invalid",
                "z" * 64,
            ):
                with self.subTest(
                    index=index,
                    invalid=invalid
                ):
                    modified = list(arguments)
                    modified[index] = invalid
                    self.assertIs(
                        self.manager.consume_authorization(
                            *modified
                        ),
                        False
                    )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    # ======================================
    # CANCELLATION: 4 TESTS
    # ======================================
    def test_cancel_pending(self):
        record = self.issue()
        self.assertTrue(
            self.manager.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assertEqual(
            self.status(record),
            "CANCELLED"
        )
    def test_cancel_approved(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.manager.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assertFalse(
            self.consume(record)
        )
        self.assertEqual(
            self.status(record),
            "CANCELLED"
        )
    def test_cancelled_cannot_be_approved(self):
        record = self.issue()
        self.assertTrue(
            self.manager.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assertFalse(
            self.approve(record)
        )
    def test_consumed_cannot_be_cancelled(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.consume(record)
        )
        self.assertFalse(
            self.manager.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    # ======================================
    # EXPIRATION AND CLOCK: 5 TESTS
    # ======================================
    def test_default_and_boundary_ttl(self):
        for ttl in (30, 300, 900):
            with self.subTest(ttl=ttl):
                record = self.issue(ttl)
                self.assertEqual(
                    record["expires_at"]
                    - record["created_at"],
                    ttl * 1000
                )
                self.assertTrue(
                    self.manager.cancel_authorization(
                        record["authorization_id"]
                    )
                )
    def test_pending_expiration(self):
        record = self.issue(30)
        with patch.object(
            self.auth,
            "_now",
            return_value=record["expires_at"]
        ):
            self.assertFalse(
                self.approve(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_approved_expiration(self):
        record = self.issue(30)
        self.assertTrue(
            self.approve(record)
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["expires_at"]
        ):
            self.assertFalse(
                self.consume(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_expiration_sweep(self):
        record = self.issue(30)
        with patch.object(
            self.auth,
            "_now",
            return_value=record["expires_at"]
        ):
            self.assertEqual(
                self.manager.expire_authorizations(),
                1
            )
            self.assertEqual(
                self.manager.expire_authorizations(),
                0
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_clock_rollback_blocks_consumption(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertFalse(
                self.consume(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
        self.assertEqual(
            self.status(record),
            "EXPIRED"
        )
        self.assertFalse(
            self.consume(record)
        )
        restarted = (
            self.auth
            .RecoveryAuthorizationManager()
        )
        self.assertFalse(
            self.consume(
                record,
                manager=restarted
            )
        )
    # ======================================
    # PERSISTENCE: 3 TESTS
    # ======================================
    def test_pending_persists_across_instances(self):
        record = self.issue()
        restarted = (
            self.auth
            .RecoveryAuthorizationManager()
        )
        self.assertEqual(
            restarted.get_authorization(
                record["authorization_id"]
            ),
            record
        )
    def test_approved_persists_across_instances(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        restarted = (
            self.auth
            .RecoveryAuthorizationManager()
        )
        self.assertTrue(
            self.consume(
                record,
                manager=restarted
            )
        )
    def test_consumed_persists_across_instances(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.consume(record)
        )
        restarted = (
            self.auth
            .RecoveryAuthorizationManager()
        )
        self.assertFalse(
            self.consume(
                record,
                manager=restarted
            )
        )
        self.assertEqual(
            restarted.get_authorization(
                record["authorization_id"]
            )["state"],
            "CONSUMED"
        )
    # ======================================
    # CONCURRENCY: 3 TESTS
    # ======================================
    def test_concurrent_single_consumption(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        managers = [
            self.auth.RecoveryAuthorizationManager()
            for _ in range(8)
        ]
        barrier = threading.Barrier(8)
        def worker(manager):
            barrier.wait(timeout=15)
            return self.consume(
                record,
                manager=manager
            )
        with ThreadPoolExecutor(
            max_workers=8
        ) as executor:
            futures = [
                executor.submit(worker, manager)
                for manager in managers
            ]
            results = [
                future.result(timeout=30)
                for future in futures
            ]
        self.assertEqual(
            results.count(True),
            1
        )
        self.assertEqual(
            results.count(False),
            7
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    def test_concurrent_duplicate_creation(self):
        managers = [
            self.auth.RecoveryAuthorizationManager()
            for _ in range(4)
        ]
        barrier = threading.Barrier(4)
        def worker(manager):
            barrier.wait(timeout=15)
            try:
                manager.create_authorization(
                    self.plan
                )
                return True
            except RuntimeError as error:
                if str(error) != (
                    "active_authorization_exists"
                ):
                    raise
                return False
        with ThreadPoolExecutor(
            max_workers=4
        ) as executor:
            futures = [
                executor.submit(worker, manager)
                for manager in managers
            ]
            results = [
                future.result(timeout=30)
                for future in futures
            ]
        self.assertEqual(
            results.count(True),
            1
        )
        self.assertEqual(
            results.count(False),
            3
        )
    def test_concurrent_cancel_and_consume(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        other = (
            self.auth
            .RecoveryAuthorizationManager()
        )
        barrier = threading.Barrier(2)
        def cancel():
            barrier.wait(timeout=15)
            return other.cancel_authorization(
                record["authorization_id"]
            )
        def consume():
            barrier.wait(timeout=15)
            return self.consume(record)
        with ThreadPoolExecutor(
            max_workers=2
        ) as executor:
            first = executor.submit(cancel)
            second = executor.submit(consume)
            cancelled = first.result(timeout=30)
            consumed = second.result(timeout=30)
        self.assertNotEqual(
            cancelled,
            consumed
        )
        expected = (
            "CANCELLED"
            if cancelled
            else "CONSUMED"
        )
        self.assertEqual(
            self.status(record),
            expected
        )
    # ======================================
    # FAILURE AND INTEGRITY: 3 TESTS
    # ======================================
    def test_database_failure_denies_consumption(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        with patch.object(
            self.manager,
            "_connect",
            side_effect=sqlite3.OperationalError(
                "Synthetic database failure"
            )
        ):
            self.assertIs(
                self.consume(record),
                False
            )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_unsupported_schema_rejected(self):
        connection = sqlite3.connect(
            str(self.database)
        )
        try:
            connection.execute(
                "PRAGMA user_version = 999"
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(RuntimeError):
            self.auth.RecoveryAuthorizationManager()
    def test_authorization_preserves_recovery_data(self):
        journal_before = (
            self.journal.load_transaction(
                self.record["transaction_id"]
            )
        )
        metadata_before = (
            self.fs
            ._load_validated_quarantine_metadata()
        )
        original_path = Path(
            self.record["source"]
        )
        content_before = (
            original_path.read_bytes()
        )
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.consume(record)
        )
        self.assertEqual(
            self.journal.load_transaction(
                self.record["transaction_id"]
            ),
            journal_before
        )
        self.assertEqual(
            self.fs
            ._load_validated_quarantine_metadata(),
            metadata_before
        )
        self.assertEqual(
            original_path.read_bytes(),
            content_before
        )
        self.assertFalse(
            Path(
                self.record["destination"]
            ).exists()
        )

    def test_temporal_rollback_before_approval(self):
        record = self.issue()
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertFalse(
                self.approve(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
        self.assertFalse(
            self.approve(record)
        )
    def test_temporal_rollback_during_query(self):
        record = self.issue()
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
        self.assertEqual(
            self.status(record),
            "EXPIRED"
        )
    def test_temporal_rollback_during_cancellation(self):
        record = self.issue()
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertFalse(
                self.manager.cancel_authorization(
                    record["authorization_id"]
                )
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_temporal_rollback_during_sweep(self):
        record = self.issue()
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertEqual(
                self.manager.expire_authorizations(),
                1
            )
            self.assertEqual(
                self.manager.expire_authorizations(),
                0
            )
        self.assertEqual(
            self.status(record),
            "EXPIRED"
        )
    def test_temporal_rollback_after_approval(self):
        record = self.issue()
        approved_time = record["created_at"] + 1000
        with patch.object(
            self.auth,
            "_now",
            return_value=approved_time
        ):
            self.assertTrue(
                self.approve(record)
            )
        with patch.object(
            self.auth,
            "_now",
            return_value=approved_time - 1
        ):
            self.assertFalse(
                self.consume(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_temporal_expiration_survives_restart(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertFalse(
                self.consume(record)
            )
        restarted = (
            self.auth.RecoveryAuthorizationManager()
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] + 1000
        ):
            stored = restarted.get_authorization(
                record["authorization_id"]
            )
            self.assertEqual(
                stored["state"],
                "EXPIRED"
            )
            self.assertFalse(
                self.consume(
                    record,
                    manager=restarted
                )
            )
    def test_temporal_clock_normalization_no_reactivation(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertFalse(
                self.consume(record)
            )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] + 1000
        ):
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
            self.assertFalse(
                self.approve(record)
            )
            self.assertFalse(
                self.consume(record)
            )
    def test_temporal_consumed_state_preserved(self):
        record = self.issue()
        self.assertTrue(
            self.approve(record)
        )
        self.assertTrue(
            self.consume(record)
        )
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assertEqual(
                self.status(record),
                "CONSUMED"
            )
            self.assertFalse(
                self.consume(record)
            )
            self.assertFalse(
                self.manager.cancel_authorization(
                    record["authorization_id"]
                )
            )

if __name__ == "__main__":
    unittest.main()
