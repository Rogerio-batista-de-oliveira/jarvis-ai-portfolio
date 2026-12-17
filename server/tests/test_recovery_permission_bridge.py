
"""Isolated integration tests for RecoveryPermissionBridge."""
import copy
import importlib
import shutil
import sqlite3
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch
import test_recovery_integration as fixture
class RecoveryPermissionBridgeTests(unittest.TestCase):
    def setUp(self):
        fixture.RecoveryIntegrationTests.setUp(self)
        isolated_tools = Path(
            self.fs.__file__
        ).resolve().parent
        isolated_server = isolated_tools.parent
        actual_server = (
            Path(__file__).resolve().parents[1]
        )
        self.assertNotEqual(
            isolated_server,
            actual_server
        )
        self.assertEqual(
            isolated_server / "data",
            self.metadata_path.parent.resolve()
        )
        isolated_permissions = (
            isolated_server / "permissions"
        )
        isolated_permissions.mkdir(
            exist_ok=False
        )
        (
            isolated_permissions / "__init__.py"
        ).write_text(
            "",
            encoding="utf-8"
        )
        shutil.copy2(
            actual_server
            / "permissions"
            / "permission_manager.py",
            isolated_permissions
            / "permission_manager.py"
        )
        shutil.copy2(
            actual_server
            / "system_tools"
            / "recovery_permission_bridge.py",
            isolated_tools
            / "recovery_permission_bridge.py"
        )
        module_patch = patch.dict(
            sys.modules,
            {}
        )
        module_patch.start()
        self.addCleanup(
            module_patch.stop
        )
        for name in tuple(sys.modules):
            if (
                name == "permissions"
                or name.startswith("permissions.")
            ):
                sys.modules.pop(name, None)
        sys.modules.pop(
            "system_tools.recovery_permission_bridge",
            None
        )
        package = sys.modules["system_tools"]
        if hasattr(
            package,
            "recovery_permission_bridge"
        ):
            delattr(
                package,
                "recovery_permission_bridge"
            )
        path_patch = patch.object(
            sys,
            "path",
            [
                str(isolated_server),
                *sys.path
            ]
        )
        path_patch.start()
        self.addCleanup(
            path_patch.stop
        )
        self.permission_module = (
            importlib.import_module(
                "permissions.permission_manager"
            )
        )
        self.assertEqual(
            Path(
                self.permission_module.__file__
            ).resolve().parent,
            isolated_permissions
        )
        self.permission_database = (
            isolated_server
            / "data"
            / "jarvis_memory.db"
        )
        self.assertFalse(
            self.permission_database.exists()
        )
        self.permissions = (
            self.permission_module.PermissionManager()
        )
        self.assertEqual(
            self.permissions.database_path.resolve(),
            self.permission_database.resolve()
        )
        self.bridge_module = (
            importlib.import_module(
                "system_tools.recovery_permission_bridge"
            )
        )
        self.assertEqual(
            Path(
                self.bridge_module.__file__
            ).resolve().parent,
            isolated_tools
        )
        self.assertIs(
            self.bridge_module.PermissionManager,
            self.permission_module.PermissionManager
        )
        self.assertIs(
            self.bridge_module.fs,
            self.fs
        )
        self.assertIs(
            self.bridge_module.planner,
            self.planner
        )
        self.assertIs(
            self.bridge_module.integration,
            self.integration
        )
        self.bridge = (
            self.bridge_module.RecoveryPermissionBridge(
                self.permissions
            )
        )
        self.assertEqual(
            self.authorization_states(),
            []
        )
    # ======================================
    # HELPERS
    # ======================================
    def make_plan(self):
        return (
            fixture.RecoveryIntegrationTests
            .make_plan(self)
        )
    def current_record(self):
        return (
            fixture.RecoveryIntegrationTests
            .current_record(self)
        )
    def move_to_quarantine(self):
        return (
            fixture.RecoveryIntegrationTests
            .move_to_quarantine(self)
        )
    def advance_revision(self):
        return (
            fixture.RecoveryIntegrationTests
            .advance_revision(self)
        )
    def parallel(self, *operations):
        return (
            fixture.RecoveryIntegrationTests
            .parallel(self, *operations)
        )
    def request(self):
        result = self.bridge.request_recovery(
            self.plan
        )
        self.assertTrue(
            result["success"],
            result
        )
        return result
    def confirm(self, request):
        return self.bridge.confirm_recovery(
            request["action_id"],
            request["plan_id"]
        )
    def action_status(self, request):
        return self.permissions.get_action_status(
            request["action_id"]
        )
    def authorization_states(self):
        connection = sqlite3.connect(
            self.database
        )
        try:
            return [
                row[0]
                for row in connection.execute(
                    "SELECT state "
                    "FROM recovery_authorizations "
                    "ORDER BY created_at, authorization_id"
                )
            ]
        finally:
            connection.close()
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
    def assert_original_preserved(self):
        self.assertTrue(
            self.original.is_file()
        )
        self.assertEqual(
            self.original.read_bytes(),
            self.content
        )
        self.assertFalse(
            self.target.exists()
        )
    def assert_no_authorization(self):
        self.assertEqual(
            self.authorization_states(),
            []
        )
    def unrelated_action(self):
        return self.permissions.create_pending_action(
            tool_name="create_file",
            arguments={
                "path": str(
                    self.workspace / "unrelated.txt"
                ),
                "content": "Synthetic test data",
            },
            description="Unrelated protected action"
        )
    # ======================================
    # 1. INITIALIZATION AND ISOLATION
    # 4 TESTS
    # ======================================
    def test_isolated_permission_database(self):
        self.assertTrue(
            self.permission_database.is_file()
        )
        self.assertEqual(
            self.permission_database.parent,
            self.database.parent
        )
        self.assertNotEqual(
            self.permission_database,
            self.database
        )
    def test_reuses_existing_permission_manager(self):
        self.assertIs(
            self.bridge._permissions,
            self.permissions
        )
    def test_invalid_permission_manager_rejected(self):
        with self.assertRaises(TypeError):
            self.bridge_module.RecoveryPermissionBridge(
                object()
            )
    def test_constructor_creates_no_authorization(self):
        with patch.object(
            self.integration,
            "RecoveryIntegration",
            side_effect=AssertionError(
                "Unexpected authorization initialization"
            )
        ):
            bridge = (
                self.bridge_module.RecoveryPermissionBridge(
                    self.permissions
                )
            )
        self.assertIs(
            bridge._permissions,
            self.permissions
        )
        self.assert_no_authorization()
    # ======================================
    # 2. RECOVERY REQUESTS
    # 6 TESTS
    # ======================================
    def test_request_creates_pending_action(self):
        result = self.request()
        self.assertEqual(
            result["status"],
            "pending_confirmation"
        )
        self.assertEqual(
            self.action_status(result),
            "pending"
        )
    def test_request_creates_no_authorization(self):
        result = self.request()
        self.assertIs(
            result["authorization_created"],
            False
        )
        self.assert_no_authorization()
    def test_request_does_not_execute(self):
        result = self.request()
        self.assertIs(
            result["execution_started"],
            False
        )
        self.assertEqual(
            self.current_record()["state"],
            "PREPARED"
        )
        self.assert_original_preserved()
    def test_pending_recovery_round_trip(self):
        request = self.request()
        pending = self.bridge.get_pending_recovery(
            request["action_id"]
        )
        self.assertEqual(
            pending["plan"],
            self.plan
        )
        self.assertEqual(
            pending["transaction_id"],
            self.record["transaction_id"]
        )
        self.assertEqual(
            pending["plan_id"],
            self.plan["plan_id"]
        )
    def test_duplicate_request_rejected(self):
        first = self.request()
        with self.assertRaises(
            self.permission_module.PendingActionConflictError
        ):
            self.bridge.request_recovery(
                self.plan
            )
        self.assertEqual(
            self.action_status(first),
            "pending"
        )
        self.assert_no_authorization()
    def test_unrelated_pending_action_blocks_request(self):
        action = self.unrelated_action()
        with self.assertRaises(
            self.permission_module.PendingActionConflictError
        ):
            self.bridge.request_recovery(
                self.plan
            )
        self.assertEqual(
            self.permissions.get_action_status(
                action.action_id
            ),
            "pending"
        )
        self.assert_no_authorization()
    # ======================================
    # 3. PLAN INTEGRITY AND BINDING
    # 6 TESTS
    # ======================================
    def test_invalid_plan_rejected(self):
        with self.assertRaises(
            (ValueError, RuntimeError)
        ):
            self.bridge.request_recovery({})
        self.assert_no_authorization()
    def test_tampered_plan_rejected(self):
        modified = copy.deepcopy(
            self.plan
        )
        modified["target_state"] = "COMPLETED"
        with self.assertRaises(
            (ValueError, RuntimeError)
        ):
            self.bridge.request_recovery(
                modified
            )
        self.assert_no_authorization()
    def test_wrong_confirmation_plan_id(self):
        request = self.request()
        wrong = "0" * 64
        if wrong == request["plan_id"]:
            wrong = "1" * 64
        result = self.bridge.confirm_recovery(
            request["action_id"],
            wrong
        )
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "confirmation_plan_mismatch"
        )
        self.assertEqual(
            self.action_status(request),
            "pending"
        )
        self.assert_no_authorization()
    def test_stale_plan_confirmation_rejected(self):
        request = self.request()
        self.advance_revision()
        result = self.confirm(request)
        self.assert_blocked(result)
        self.assertEqual(
            self.action_status(request),
            "pending"
        )
        self.assert_no_authorization()
    def test_persisted_plan_binding_mismatch(self):
        request = self.request()
        pending = (
            self.permissions.get_pending_action(
                request["action_id"]
            )
        )
        modified = copy.deepcopy(
            pending
        )
        modified.arguments["transaction_id"] = (
            "0" * 32
        )
        with patch.object(
            self.permissions,
            "get_pending_action",
            return_value=modified
        ):
            result = self.confirm(request)
        self.assert_blocked(result)
        self.assert_no_authorization()
    def test_unrelated_action_cannot_be_confirmed(self):
        action = self.unrelated_action()
        result = self.bridge.confirm_recovery(
            action.action_id,
            self.plan["plan_id"]
        )
        self.assert_blocked(result)
        self.assertEqual(
            self.permissions.get_action_status(
                action.action_id
            ),
            "pending"
        )
        self.assert_no_authorization()
    # ======================================
    # 4. CONFIRMATION AND EXECUTION
    # 6 TESTS
    # ======================================
    def test_confirm_prepared_rollback(self):
        request = self.request()
        result = self.confirm(request)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            self.current_record()["state"],
            "ROLLED_BACK"
        )
        self.assert_original_preserved()
    def test_confirm_metadata_commit(self):
        self.move_to_quarantine()
        request = self.request()
        result = self.confirm(request)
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
        self.assertFalse(
            self.original.exists()
        )
        metadata = (
            self.fs._load_validated_quarantine_metadata()
        )
        self.assertEqual(
            metadata[self.target.name],
            self.entry
        )
    def test_confirmation_consumes_authorization(self):
        request = self.request()
        result = self.confirm(request)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertIs(
            result["authorization_consumed"],
            True
        )
        self.assertEqual(
            self.authorization_states(),
            ["CONSUMED"]
        )
    def test_successful_confirmation_resolves_pending_action(self):
        request = self.request()
        result = self.confirm(request)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertIsNone(
            self.permissions.get_pending_action(
                request["action_id"]
            )
        )
        self.assertNotIn(
            self.action_status(request),
            {
                "pending",
                "executing",
                "interrupted",
            }
        )
    def test_confirmation_does_not_expose_authorization_id(self):
        request = self.request()
        result = self.confirm(request)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertNotIn(
            "authorization_id",
            result
        )
        self.assertNotIn(
            "authorization_id",
            request
        )
    def test_confirmation_uses_fixed_authorization_ttl(self):
        request = self.request()
        original = (
            self.integration.RecoveryIntegration
            .request_authorization
        )
        calls = []
        def observe(
            service,
            plan,
            ttl_seconds=300
        ):
            calls.append(ttl_seconds)
            return original(
                service,
                plan,
                ttl_seconds=ttl_seconds
            )
        with patch.object(
            self.integration.RecoveryIntegration,
            "request_authorization",
            new=observe
        ):
            result = self.confirm(request)
        self.assertTrue(
            result["success"],
            result
        )
        self.assertEqual(
            calls,
            [300]
        )
    # ======================================
    # 5. CANCELLATION AND REPLAY
    # 5 TESTS
    # ======================================
    def test_cancel_pending_recovery(self):
        request = self.request()
        self.assertTrue(
            self.bridge.cancel_recovery(
                request["action_id"]
            )
        )
        self.assertIsNone(
            self.bridge.get_pending_recovery(
                request["action_id"]
            )
        )
        self.assert_no_authorization()
    def test_cancelled_recovery_cannot_execute(self):
        request = self.request()
        self.assertTrue(
            self.bridge.cancel_recovery(
                request["action_id"]
            )
        )
        self.assert_blocked(
            self.confirm(request)
        )
        self.assert_no_authorization()
        self.assert_original_preserved()
    def test_confirmed_action_cannot_be_replayed(self):
        request = self.request()
        first = self.confirm(request)
        self.assertTrue(
            first["success"],
            first
        )
        second = self.confirm(request)
        self.assert_blocked(second)
        self.assertEqual(
            self.authorization_states(),
            ["CONSUMED"]
        )
    def test_unknown_action_identifier(self):
        identifier = str(
            uuid.uuid4()
        )
        self.assertIsNone(
            self.bridge.get_pending_recovery(
                identifier
            )
        )
        self.assertFalse(
            self.bridge.cancel_recovery(
                identifier
            )
        )
        self.assert_blocked(
            self.bridge.confirm_recovery(
                identifier,
                self.plan["plan_id"]
            )
        )
        self.assert_no_authorization()
    def test_invalid_action_identifiers(self):
        for value in (
            None,
            "",
            123,
            "../invalid",
            "not-a-uuid",
            str(uuid.uuid1()),
        ):
            with self.subTest(value=value):
                self.assertIsNone(
                    self.bridge.get_pending_recovery(
                        value
                    )
                )
                self.assertFalse(
                    self.bridge.cancel_recovery(
                        value
                    )
                )
                self.assert_blocked(
                    self.bridge.confirm_recovery(
                        value,
                        self.plan["plan_id"]
                    )
                )
        self.assert_no_authorization()
    # ======================================
    # 6. CONCURRENCY
    # 5 TESTS
    # ======================================
    def test_concurrent_confirmation_single_execution(self):
        request = self.request()
        results = self.parallel(
            lambda: self.confirm(request),
            lambda: self.confirm(request)
        )
        self.assertEqual(
            sum(
                result["success"] is True
                for result in results
            ),
            1
        )
        self.assertEqual(
            self.authorization_states(),
            ["CONSUMED"]
        )
    def test_concurrent_confirmation_across_bridges(self):
        request = self.request()
        second_bridge = (
            self.bridge_module.RecoveryPermissionBridge(
                self.permissions
            )
        )
        results = self.parallel(
            lambda: self.confirm(request),
            lambda: second_bridge.confirm_recovery(
                request["action_id"],
                request["plan_id"]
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
            self.authorization_states(),
            ["CONSUMED"]
        )
    def test_concurrent_cancel_and_confirmation(self):
        request = self.request()
        cancelled, confirmed = self.parallel(
            lambda: self.bridge.cancel_recovery(
                request["action_id"]
            ),
            lambda: self.confirm(request)
        )
        self.assertNotEqual(
            cancelled is True,
            confirmed["success"] is True
        )
        if cancelled:
            self.assert_no_authorization()
            self.assertEqual(
                self.current_record()["state"],
                "PREPARED"
            )
        else:
            self.assertEqual(
                self.authorization_states(),
                ["CONSUMED"]
            )
            self.assertEqual(
                self.current_record()["state"],
                "ROLLED_BACK"
            )
    def test_concurrent_duplicate_requests(self):
        def attempt():
            try:
                return self.bridge.request_recovery(
                    self.plan
                )["success"]
            except (
                self.permission_module
                .PendingActionConflictError
            ):
                return False
        results = self.parallel(
            attempt,
            attempt
        )
        self.assertEqual(
            sum(result is True for result in results),
            1
        )
        self.assert_no_authorization()
    def test_concurrent_cancellation_single_success(self):
        request = self.request()
        def cancel():
            return self.bridge.cancel_recovery(
                request["action_id"]
            )
        results = self.parallel(
            cancel,
            cancel
        )
        self.assertEqual(
            sum(result is True for result in results),
            1
        )
        self.assert_no_authorization()
    # ======================================
    # 7. FAILURES AND INTERRUPTIONS
    # 8 TESTS
    # ======================================
    def test_claim_failure_blocks_execution(self):
        request = self.request()
        with patch.object(
            self.permissions,
            "claim_action",
            return_value=None
        ):
            result = self.confirm(request)
        self.assert_blocked(result)
        self.assert_no_authorization()
        self.assert_original_preserved()
    def test_authorization_creation_failure_interrupts_action(self):
        request = self.request()
        with patch.object(
            self.integration.RecoveryIntegration,
            "request_authorization",
            side_effect=RuntimeError(
                "Synthetic authorization failure"
            )
        ):
            result = self.confirm(request)
        self.assertFalse(
            result["success"]
        )
        self.assertEqual(
            self.action_status(request),
            "interrupted"
        )
        self.assert_no_authorization()
        self.assert_original_preserved()
    def test_authorization_approval_failure_cancels_token(self):
        request = self.request()
        with patch.object(
            self.integration.RecoveryIntegration,
            "approve_authorization",
            return_value=False
        ):
            result = self.confirm(request)
        self.assertFalse(
            result["success"]
        )
        self.assertEqual(
            self.action_status(request),
            "interrupted"
        )
        self.assertEqual(
            self.authorization_states(),
            ["CANCELLED"]
        )
        self.assert_original_preserved()
    def test_execution_exception_requires_manual_review(self):
        request = self.request()
        with patch.object(
            self.integration.RecoveryIntegration,
            "execute_authorized_recovery",
            side_effect=RuntimeError(
                "Synthetic execution failure"
            )
        ):
            result = self.confirm(request)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["manual_review_required"]
        )
        self.assertIsNone(
            result["execution_started"]
        )
        self.assertEqual(
            self.action_status(request),
            "interrupted"
        )
        self.assertEqual(
            self.authorization_states(),
            ["CANCELLED"]
        )
    def test_metadata_failure_preserves_consumed_authorization(self):
        self.move_to_quarantine()
        request = self.request()
        with patch.object(
            self.fs,
            "_save_validated_quarantine_metadata",
            side_effect=OSError(
                "Synthetic metadata failure"
            )
        ):
            result = self.confirm(request)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["manual_review_required"]
        )
        self.assertEqual(
            self.authorization_states(),
            ["CONSUMED"]
        )
        self.assertEqual(
            self.action_status(request),
            "interrupted"
        )
        self.assertEqual(
            self.target.read_bytes(),
            self.content
        )
    def test_permission_completion_failure_preserves_recovery(self):
        request = self.request()
        with patch.object(
            self.permissions,
            "complete_action",
            return_value=False
        ):
            result = self.confirm(request)
        self.assertFalse(
            result["success"]
        )
        self.assertTrue(
            result["manual_review_required"]
        )
        self.assertIs(
            result["authorization_consumed"],
            True
        )
        self.assertEqual(
            self.current_record()["state"],
            "ROLLED_BACK"
        )
        self.assertEqual(
            self.action_status(request),
            "interrupted"
        )
        self.assertEqual(
            self.authorization_states(),
            ["CONSUMED"]
        )
        self.assert_original_preserved()
    def test_interrupted_action_cannot_be_replayed(self):
        request = self.request()
        with patch.object(
            self.integration.RecoveryIntegration,
            "approve_authorization",
            return_value=False
        ):
            first = self.confirm(request)
        self.assertFalse(
            first["success"]
        )
        second = self.confirm(request)
        self.assert_blocked(second)
        self.assertEqual(
            self.authorization_states(),
            ["CANCELLED"]
        )
    def test_restart_interrupts_claimed_recovery(self):
        request = self.request()
        claimed = self.permissions.claim_action(
            request["action_id"]
        )
        self.assertIsNotNone(
            claimed
        )
        self.assertEqual(
            self.action_status(request),
            "executing"
        )
        restarted_manager = (
            self.permission_module.PermissionManager()
        )
        restarted_bridge = (
            self.bridge_module.RecoveryPermissionBridge(
                restarted_manager
            )
        )
        self.assertEqual(
            restarted_manager.get_action_status(
                request["action_id"]
            ),
            "interrupted"
        )
        result = restarted_bridge.confirm_recovery(
            request["action_id"],
            request["plan_id"]
        )
        self.assert_blocked(result)
        self.assert_no_authorization()
        self.assert_original_preserved()
if __name__ == "__main__":
    unittest.main()
