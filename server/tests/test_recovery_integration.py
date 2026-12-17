
"""Persistent recovery authorization integration tests.
All recovery operations use isolated temporary storage.
The production application and database are not used.
"""
import copy
import importlib
import inspect
import shutil
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
import test_recovery_executor as fixture
class RecoveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        fixture.RecoveryExecutorTests.setUp(self)
        isolated_tools = Path(
            self.fs.__file__
        ).resolve().parent
        actual_tools = (
            Path(__file__).resolve().parents[1]
            / "system_tools"
        )
        self.assertNotEqual(
            isolated_tools,
            actual_tools
        )
        for name in (
            "recovery_authorization",
            "recovery_integration",
        ):
            shutil.copy2(
                actual_tools / (name + ".py"),
                isolated_tools / (name + ".py")
            )
            sys.modules.pop(
                "system_tools." + name,
                None
            )
            package = sys.modules["system_tools"]
            if hasattr(package, name):
                delattr(package, name)
        self.auth = importlib.import_module(
            "system_tools.recovery_authorization"
        )
        self.integration = importlib.import_module(
            "system_tools.recovery_integration"
        )
        for module in (
            self.auth,
            self.integration,
        ):
            self.assertEqual(
                Path(module.__file__).resolve().parent,
                isolated_tools
            )
        self.assertIs(
            self.integration.fs,
            self.fs
        )
        self.assertIs(
            self.integration.authorization,
            self.auth
        )
        self.assertIs(
            self.integration.executor,
            self.executor
        )
        self.assertIs(
            self.integration.planner,
            self.planner
        )
        self.database = self.auth._database_path()
        self.assertEqual(
            self.database.parent.resolve(),
            self.metadata_path.parent.resolve()
        )
        self.assertFalse(
            self.database.exists()
        )
        self.record = (
            fixture.RecoveryExecutorTests
            .prepare_delete(self)
        )
        self.plan = self.make_plan()
        self.service = (
            self.integration.RecoveryIntegration()
        )
        self.assertTrue(
            self.database.is_file()
        )
    # ======================================
    # HELPERS
    # ======================================
    def make_plan(self):
        result = self.planner.create_recovery_plan(
            self.record["transaction_id"]
        )
        self.assertTrue(
            result["success"],
            result
        )
        return result["plan"]
    def issue(self, ttl=300):
        return self.service.request_authorization(
            self.plan,
            ttl_seconds=ttl
        )
    def approve(self, record):
        return self.service.approve_authorization(
            record["authorization_id"],
            self.plan
        )
    def approved(self, ttl=300):
        record = self.issue(ttl)
        self.assertTrue(
            self.approve(record)
        )
        return record
    def status(self, record):
        return self.service.get_authorization(
            record["authorization_id"]
        )["state"]
    def execute(self, record, plan=None):
        return self.service.execute_authorized_recovery(
            self.plan if plan is None else plan,
            record["authorization_id"]
        )
    def current_record(self):
        return self.journal.load_transaction(
            self.record["transaction_id"]
        )
    def assert_blocked(self, result):
        self.assertIs(
            result["success"],
            False
        )
        self.assertIs(
            result["execution_started"],
            False
        )
        self.assertIs(
            result["authorization_consumed"],
            False
        )
    def move_to_quarantine(self):
        self.original.rename(self.target)
        self.record = (
            self.journal.transition_transaction(
                self.record["transaction_id"],
                "PREPARED",
                "FILE_MOVED"
            )
        )
        self.plan = self.make_plan()
    def advance_revision(self):
        current = self.current_record()
        self.record = (
            self.journal.transition_transaction(
                current["transaction_id"],
                current["state"],
                "RECOVERY_REQUIRED"
            )
        )
        return self.make_plan()
    def parallel(self, *operations):
        barrier = threading.Barrier(
            len(operations)
        )
        def invoke(operation):
            barrier.wait(timeout=30)
            return operation()
        with ThreadPoolExecutor(
            max_workers=len(operations)
        ) as pool:
            futures = [
                pool.submit(invoke, operation)
                for operation in operations
            ]
            return [
                future.result(timeout=90)
                for future in futures
            ]
    # ======================================
    # GROUP 1 - REQUEST AND APPROVAL (6)
    # ======================================
    def test_request_creates_pending(self):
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
    def test_explicit_approval(self):
        record = self.issue()
        self.assertTrue(self.approve(record))
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_duplicate_approval_denied(self):
        record = self.approved()
        self.assertFalse(self.approve(record))
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_duplicate_request_denied(self):
        record = self.issue()
        with self.assertRaises(RuntimeError):
            self.issue()
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
    def test_invalid_ttl(self):
        for value in (0, 29, 901, True, "300"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.issue(value)
    def test_invalid_plan_request(self):
        for value in (None, [], {}, "plan"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.service.request_authorization(
                        value
                    )
    # ======================================
    # GROUP 2 - PLAN BINDING (6)
    # ======================================
    def test_tampered_plan_approval(self):
        record = self.issue()
        changed = copy.deepcopy(self.plan)
        changed["expected_revision"] += 1
        self.assertFalse(
            self.service.approve_authorization(
                record["authorization_id"],
                changed
            )
        )
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
    def test_tampered_plan_execution(self):
        record = self.approved()
        changed = copy.deepcopy(self.plan)
        changed["expected_revision"] += 1
        self.assert_blocked(
            self.execute(record, changed)
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_stale_plan_approval(self):
        record = self.issue()
        self.advance_revision()
        self.assertFalse(
            self.approve(record)
        )
    def test_stale_plan_execution(self):
        record = self.approved()
        self.advance_revision()
        self.assert_blocked(
            self.execute(record)
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_new_plan_old_authorization(self):
        record = self.approved()
        new_plan = self.advance_revision()
        self.assertNotEqual(
            self.plan["plan_id"],
            new_plan["plan_id"]
        )
        result = self.execute(
            record,
            new_plan
        )
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "authorization_binding_mismatch"
        )
    def test_unknown_authorization_binding(self):
        result = (
            self.service.execute_authorized_recovery(
                self.plan,
                "f" * 64
            )
        )
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "authorization_not_found"
        )
    # ======================================
    # GROUP 3 - AUTHORIZED EXECUTION (6)
    # ======================================
    def test_authorized_rollback(self):
        record = self.approved()
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertEqual(
            self.current_record()["state"],
            "ROLLED_BACK"
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    def test_authorized_metadata_commit(self):
        self.move_to_quarantine()
        record = self.approved()
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.current_record()["state"],
            "COMPLETED"
        )
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertEqual(
            metadata[self.target.name],
            self.entry
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    def test_authorized_finalize_commit(self):
        self.move_to_quarantine()
        self.fs._save_validated_quarantine_metadata({
            self.target.name: self.entry
        })
        self.record = (
            self.journal.transition_transaction(
                self.record["transaction_id"],
                "FILE_MOVED",
                "METADATA_COMMITTED"
            )
        )
        self.plan = self.make_plan()
        record = self.approved()
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.current_record()["state"],
            "COMPLETED"
        )
    def test_rollback_preserves_file_content(self):
        record = self.approved()
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertFalse(
            self.target.exists()
        )
    def test_commit_preserves_file_content(self):
        self.move_to_quarantine()
        record = self.approved()
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
        self.assertFalse(
            self.original.exists()
        )
    def test_approved_execution_after_restart(self):
        record = self.approved()
        self.service = (
            self.integration.RecoveryIntegration()
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
        result = self.execute(record)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    # ======================================
    # GROUP 4 - DENIAL AND REPLAY (6)
    # ======================================
    def test_pending_execution_denied(self):
        record = self.issue()
        self.assert_blocked(
            self.execute(record)
        )
        self.assertEqual(
            self.status(record),
            "PENDING"
        )
        self.assertEqual(
            self.current_record()["state"],
            "PREPARED"
        )
    def test_cancel_pending(self):
        record = self.issue()
        self.assertTrue(
            self.service.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assertFalse(
            self.approve(record)
        )
        self.assert_blocked(
            self.execute(record)
        )
        self.assertEqual(
            self.status(record),
            "CANCELLED"
        )
    def test_cancel_approved(self):
        record = self.approved()
        self.assertTrue(
            self.service.cancel_authorization(
                record["authorization_id"]
            )
        )
        self.assert_blocked(
            self.execute(record)
        )
        self.assertEqual(
            self.status(record),
            "CANCELLED"
        )
    def test_consumed_authorization_replay(self):
        record = self.approved()
        self.assertTrue(
            self.execute(record)["success"]
        )
        terminal = self.current_record()
        self.assert_blocked(
            self.execute(record)
        )
        self.assertEqual(
            self.current_record(),
            terminal
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    def test_invalid_authorization_identifiers(self):
        for identifier in (
            None, True, 123, "", "../token",
            "A" * 64, "a" * 63,
        ):
            with self.subTest(identifier=identifier):
                self.assertIsNone(
                    self.service.get_authorization(
                        identifier
                    )
                )
                self.assertFalse(
                    self.service.cancel_authorization(
                        identifier
                    )
                )
                self.assertFalse(
                    self.service.approve_authorization(
                        identifier,
                        self.plan
                    )
                )
                self.assert_blocked(
                    self.service.execute_authorized_recovery(
                        self.plan,
                        identifier
                    )
                )
    def test_caller_cannot_supply_callback(self):
        record = self.approved()
        signature = inspect.signature(
            self.service.execute_authorized_recovery
        )
        self.assertEqual(
            list(signature.parameters),
            ["plan", "authorization_id"]
        )
        with self.assertRaises(TypeError):
            self.service.execute_authorized_recovery(
                self.plan,
                record["authorization_id"],
                consume_authorization=lambda *args: True
            )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    # ======================================
    # GROUP 5 - TEMPORAL SECURITY (5)
    # ======================================
    def test_pending_expiration(self):
        record = self.issue(ttl=30)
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
        record = self.approved(ttl=30)
        with patch.object(
            self.auth,
            "_now",
            return_value=record["expires_at"]
        ):
            self.assert_blocked(
                self.execute(record)
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
    def test_clock_rollback_blocks_execution(self):
        record = self.approved()
        with patch.object(
            self.auth,
            "_now",
            return_value=record["created_at"] - 1
        ):
            self.assert_blocked(
                self.execute(record)
            )
        self.assertEqual(
            self.status(record),
            "EXPIRED"
        )
    def test_expiration_persists_after_restart(self):
        record = self.approved(ttl=30)
        with patch.object(
            self.auth,
            "_now",
            return_value=record["expires_at"]
        ):
            self.assert_blocked(
                self.execute(record)
            )
            self.service = (
                self.integration.RecoveryIntegration()
            )
            self.assertEqual(
                self.status(record),
                "EXPIRED"
            )
        self.assert_blocked(
            self.execute(record)
        )
    def test_clock_change_before_atomic_consumption(self):
        record = self.approved()
        manager = self.service._manager
        real_consume = manager.consume_authorization
        def delayed_consume(*args):
            with patch.object(
                self.auth,
                "_now",
                return_value=record["expires_at"]
            ):
                return real_consume(*args)
        with patch.object(
            manager,
            "consume_authorization",
            side_effect=delayed_consume
        ):
            result = self.execute(record)
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "authorization_denied"
        )
        self.assertEqual(
            self.status(record),
            "EXPIRED"
        )
    # ======================================
    # GROUP 6 - CONCURRENCY (5)
    # ======================================
    def test_concurrent_requests(self):
        def request():
            try:
                return self.issue()
            except RuntimeError:
                return None
        results = self.parallel(
            request,
            request
        )
        self.assertEqual(
            sum(result is not None for result in results),
            1
        )
    def test_concurrent_approvals(self):
        record = self.issue()
        results = self.parallel(
            lambda: self.approve(record),
            lambda: self.approve(record)
        )
        self.assertEqual(
            results.count(True),
            1
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_concurrent_execution(self):
        record = self.approved()
        results = self.parallel(
            lambda: self.execute(record),
            lambda: self.execute(record)
        )
        self.assertEqual(
            sum(
                result["success"] is True
                for result in results
            ),
            1
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
        self.assertEqual(
            self.current_record()["state"],
            "ROLLED_BACK"
        )
    def test_concurrent_cancel_and_execution(self):
        record = self.approved()
        cancelled, executed = self.parallel(
            lambda: self.service.cancel_authorization(
                record["authorization_id"]
            ),
            lambda: self.execute(record)
        )
        self.assertNotEqual(
            cancelled,
            executed["success"]
        )
        if cancelled:
            self.assert_blocked(executed)
            self.assertEqual(
                self.status(record),
                "CANCELLED"
            )
        else:
            self.assertEqual(
                self.status(record),
                "CONSUMED"
            )
    def test_concurrent_execution_across_instances(self):
        record = self.approved()
        second = (
            self.integration.RecoveryIntegration()
        )
        results = self.parallel(
            lambda: self.execute(record),
            lambda: second.execute_authorized_recovery(
                self.plan,
                record["authorization_id"]
            )
        )
        self.assertEqual(
            sum(
                result["success"] is True
                for result in results
            ),
            1
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
    # ======================================
    # GROUP 7 - FAILURE AND RECOVERY (6)
    # ======================================
    def test_storage_query_failure_blocks_execution(self):
        record = self.approved()
        with patch.object(
            self.service._manager,
            "get_authorization",
            side_effect=OSError("Synthetic failure")
        ):
            result = self.execute(record)
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "authorization_storage_unavailable"
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_consumption_storage_failure(self):
        record = self.approved()
        manager = self.service._manager
        real_transaction = manager._transaction
        real_consume = manager.consume_authorization
        def failing_consume(*args):
            with patch.object(
                manager,
                "_transaction",
                side_effect=OSError("Synthetic failure")
            ):
                return real_consume(*args)
        with patch.object(
            manager,
            "consume_authorization",
            side_effect=failing_consume
        ):
            result = self.execute(record)
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "authorization_denied"
        )
        self.assertEqual(
            self.status(record),
            "APPROVED"
        )
    def test_corrupted_clock_guard_blocks_execution(self):
        record = self.approved()
        with self.service._manager._transaction() as db:
            db.execute(
                "DELETE FROM recovery_clock_guard"
            )
        result = self.execute(record)
        self.assert_blocked(result)
        self.assertEqual(
            self.current_record()["state"],
            "PREPARED"
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
    def test_metadata_failure_consumes_authorization(self):
        self.move_to_quarantine()
        record = self.approved()
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError("Synthetic failure")
        ):
            result = self.execute(record)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertTrue(
            result["execution_started"]
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
    def test_transition_failure_requires_new_authorization(self):
        record = self.approved()
        with patch.object(
            self.journal,
            "transition_transaction",
            side_effect=OSError("Synthetic failure")
        ):
            result = self.execute(record)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
        self.assert_blocked(
            self.execute(record)
        )
        self.plan = self.make_plan()
        replacement = self.approved()
        self.assertNotEqual(
            replacement["authorization_id"],
            record["authorization_id"]
        )
        self.assertTrue(
            self.execute(replacement)["success"]
        )
    def test_partial_commit_requires_fresh_plan(self):
        self.move_to_quarantine()
        record = self.approved()
        real_transition = (
            self.journal.transition_transaction
        )
        def fail_final_transition(
            identifier,
            expected_state,
            new_state
        ):
            if new_state == "COMPLETED":
                raise OSError(
                    "Synthetic final transition failure"
                )
            return real_transition(
                identifier,
                expected_state,
                new_state
            )
        with patch.object(
            self.journal,
            "transition_transaction",
            side_effect=fail_final_transition
        ):
            result = self.execute(record)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["authorization_consumed"]
        )
        self.assertEqual(
            self.status(record),
            "CONSUMED"
        )
        self.assertEqual(
            self.current_record()["state"],
            "METADATA_COMMITTED"
        )
        self.assert_blocked(
            self.execute(record)
        )
        self.plan = self.make_plan()
        replacement = self.approved()
        result = self.execute(replacement)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.current_record()["state"],
            "COMPLETED"
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
if __name__ == "__main__":
    unittest.main()
