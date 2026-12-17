"""Security tests for interrupted recovery revocation."""
import unittest
import threading
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch
from system_tools import interrupted_recovery as ir
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
AUTHORIZATION = "c" * 64
class InterruptedRevocationTests(unittest.TestCase):
    def setUp(self):
        self.permissions = Mock(
            spec=ir.PermissionManager
        )
        self.permissions.get_action_status.return_value = (
            "interrupted"
        )
        self.resolver = (
            ir.InterruptedRecoveryResolver(
                self.permissions
            )
        )
        self.record = {
            "authorization_id": AUTHORIZATION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "state": "APPROVED",
            "created_at": 1000000,
            "updated_at": 1000000,
            "expires_at": 1300000,
            "approved_at": 1000000,
            "consumed_at": None,
        }
        self.snapshot = {
            "records": [self.record],
            "clock_rollback_detected": False,
        }
        self.diagnosis = {
            "success": True,
            "action_id": ACTION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "transaction_state": "FILE_MOVED",
            "transaction_revision": 1,
        }
        self.manager = Mock()
        self.manager.revoke_authorization.side_effect = (
            self.revoke_record
        )
        self.factory = self.start_patch(
            ir.authorization,
            "RecoveryAuthorizationManager",
            return_value=self.manager,
        )
        self.reader = self.start_patch(
            ir,
            "_read_authorizations",
            side_effect=lambda identifier: deepcopy(
                self.snapshot
            ),
        )
        self.diagnostic = self.start_patch(
            self.resolver,
            "diagnose_interrupted_recovery",
            side_effect=self.diagnose,
        )
    def start_patch(self, obj, name, **kwargs):
        patcher = patch.object(
            obj,
            name,
            **kwargs,
        )
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result
    def diagnose(self, identifier):
        result = deepcopy(self.diagnosis)
        result["decision"] = ir._classify(
            {
                "state": result["transaction_state"]
            },
            self.snapshot,
            PLAN,
        )
        return result
    def revoke_record(
        self,
        identifier,
        plan_id,
        transaction_id,
    ):
        if (
            identifier != AUTHORIZATION
            or plan_id != PLAN
            or transaction_id != TRANSACTION
            or self.record["state"] not in ir.ACTIVE_STATES
        ):
            return False
        self.record["state"] = "CANCELLED"
        return True
    def invoke(
        self,
        action=ACTION,
        plan=PLAN,
        transaction=TRANSACTION,
        confirmed=True,
    ):
        result = (
            self.resolver.revoke_interrupted_authorization(
                action,
                plan,
                transaction,
                confirmed=confirmed,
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
        self.assertIs(
            result["discard_authorized"],
            False,
        )
        self.assertIs(
            result["manual_review_required"],
            True,
        )
        self.permissions.discard_interrupted_action.assert_not_called()
        self.permissions.claim_action.assert_not_called()
        self.permissions.complete_action.assert_not_called()
        return result
    def blocked(self, result, reason):
        self.assertIs(result["success"], False)
        self.assertEqual(result["reason"], reason)
        self.manager.revoke_authorization.assert_not_called()
    def test_01_revoke_approved(self):
        result = self.invoke()
        self.assertTrue(result["success"])
        self.assertTrue(result["authorization_revoked"])
        self.assertEqual(
            self.record["state"],
            "CANCELLED",
        )
        self.manager.revoke_authorization.assert_called_once_with(
            AUTHORIZATION,
            PLAN,
            TRANSACTION,
        )
    def test_02_revoke_pending(self):
        self.record["state"] = "PENDING"
        self.record["approved_at"] = None
        result = self.invoke()
        self.assertTrue(result["success"])
        self.assertEqual(
            self.record["state"],
            "CANCELLED",
        )
    def test_03_explicit_confirmation(self):
        for value in (False, None, 1, "true"):
            with self.subTest(value=value):
                self.blocked(
                    self.invoke(confirmed=value),
                    "explicit_confirmation_required",
                )
        self.factory.assert_not_called()
    def test_04_invalid_action_identifier(self):
        for value in (
            None,
            True,
            "",
            "invalid",
            ACTION.upper(),
        ):
            with self.subTest(value=value):
                self.blocked(
                    self.invoke(action=value),
                    "invalid_action_identifier",
                )
    def test_05_invalid_plan_identifier(self):
        for value in (
            None,
            True,
            "",
            "a" * 63,
            PLAN.upper(),
        ):
            self.blocked(
                self.invoke(plan=value),
                "invalid_recovery_binding",
            )
    def test_06_invalid_transaction_identifier(self):
        for value in (
            None,
            True,
            "",
            "b" * 31,
            TRANSACTION.upper(),
        ):
            self.blocked(
                self.invoke(transaction=value),
                "invalid_recovery_binding",
            )
    def test_07_diagnosis_failed(self):
        self.diagnosis["success"] = False
        self.blocked(
            self.invoke(),
            "diagnosis_failed",
        )
    def test_08_wrong_plan_binding(self):
        self.blocked(
            self.invoke(plan="d" * 64),
            "recovery_binding_mismatch",
        )
    def test_09_wrong_transaction_binding(self):
        self.blocked(
            self.invoke(transaction="e" * 32),
            "recovery_binding_mismatch",
        )
    def test_10_consumed_authorization_preserved(self):
        self.record["state"] = "CONSUMED"
        self.record["consumed_at"] = 1000000
        before = deepcopy(self.record)
        self.blocked(
            self.invoke(),
            "no_revocable_authorization",
        )
        self.assertEqual(self.record, before)
    def test_11_inactive_authorizations(self):
        for state in ("CANCELLED", "EXPIRED"):
            self.record["state"] = state
            self.blocked(
                self.invoke(),
                "no_revocable_authorization",
            )
    def test_12_missing_storage(self):
        self.reader.side_effect = None
        self.reader.return_value = None
        self.blocked(
            self.invoke(),
            "authorization_storage_unavailable",
        )
    def test_13_clock_rollback(self):
        self.reader.side_effect = None
        self.reader.return_value = {
            "records": [deepcopy(self.record)],
            "clock_rollback_detected": True,
        }
        self.blocked(
            self.invoke(),
            "authorization_storage_unavailable",
        )
    def test_14_multiple_active_authorizations(self):
        self.reader.side_effect = None
        second = deepcopy(self.record)
        second["authorization_id"] = "d" * 64
        self.reader.return_value = {
            "records": [deepcopy(self.record), second],
            "clock_rollback_detected": False,
        }
        self.blocked(
            self.invoke(),
            "invalid_active_authorization_count",
        )
    def test_15_diagnosis_changed(self):
        first = self.diagnose(ACTION)
        changed = dict(
            first,
            transaction_revision=2,
        )
        self.diagnostic.side_effect = [
            first,
            changed,
        ]
        self.blocked(
            self.invoke(),
            "diagnosis_changed",
        )
    def test_16_action_state_changed(self):
        self.permissions.get_action_status.return_value = (
            "executing"
        )
        self.blocked(
            self.invoke(),
            "action_state_changed",
        )
    def test_17_revocation_denied(self):
        self.manager.revoke_authorization.side_effect = None
        self.manager.revoke_authorization.return_value = False
        result = self.invoke()
        self.assertFalse(result["success"])
        self.assertEqual(
            result["reason"],
            "revocation_not_confirmed",
        )
        self.assertEqual(
            self.record["state"],
            "APPROVED",
        )
    def test_18_unknown_commit_outcome(self):
        def fail_after_commit(*args):
            self.record["state"] = "CANCELLED"
            raise RuntimeError(
                "Synthetic interruption after commit"
            )
        self.manager.revoke_authorization.side_effect = (
            fail_after_commit
        )
        result = self.invoke()
        self.assertFalse(result["success"])
        self.assertTrue(result["revocation_attempted"])
        self.assertIsNone(
            result["authorization_revoked"]
        )
        self.assertEqual(
            self.record["state"],
            "CANCELLED",
        )
    def test_19_post_revocation_revision_changed(self):
        def change_revision(*args):
            revoked = self.revoke_record(*args)
            self.diagnosis["transaction_revision"] = 2
            return revoked
        self.manager.revoke_authorization.side_effect = (
            change_revision
        )
        result = self.invoke()
        self.assertFalse(result["success"])
        self.assertTrue(result["authorization_revoked"])
        self.assertEqual(
            result["reason"],
            "post_revocation_review_required",
        )
    def test_20_concurrent_revocation(self):
        barrier = threading.Barrier(2)
        def invoke():
            barrier.wait(timeout=10)
            return self.invoke()
        with ThreadPoolExecutor(
            max_workers=2
        ) as executor:
            futures = [
                executor.submit(invoke)
                for _ in range(2)
            ]
            results = [
                future.result(timeout=30)
                for future in futures
            ]
        self.assertEqual(
            sum(
                result["success"] is True
                for result in results
            ),
            1,
        )
        self.manager.revoke_authorization.assert_called_once()
        self.assertEqual(
            self.record["state"],
            "CANCELLED",
        )
if __name__ == "__main__":
    unittest.main()
