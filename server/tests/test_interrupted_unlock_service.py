
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch
from system_tools import interrupted_unlock_service as service
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
class InterruptedUnlockServiceTests(
    unittest.TestCase
):
    def setUp(self):
        self.manager = Mock(
            spec=service.PermissionManager
        )
        self.manager.get_action_status.return_value = (
            "interrupted"
        )
        self.service = (
            service.InterruptedUnlockService(
                self.manager
            )
        )
        self.verification = {
            "success": True,
            "verification_version": 1,
            "physical_state_verified": True,
            "metadata_verified": True,
            "authorization_verified": True,
            "terminal_state_verified": True,
            "read_only": True,
            "execution_authorized": False,
            "discard_authorized": False,
            "automatic_retry_allowed": False,
            "manual_review_required": True,
            "action_id": ACTION,
            "plan_id": PLAN,
            "transaction_id": TRANSACTION,
            "transaction_revision": 3,
            "transaction_state": "COMPLETED",
        }
        self.verifier_patch = patch.object(
            service.verifier,
            "verify_interrupted_terminal_state",
            side_effect=lambda *args: deepcopy(
                self.verification
            ),
        )
        self.verify = self.verifier_patch.start()
        self.addCleanup(
            self.verifier_patch.stop
        )
    def invoke(self, **overrides):
        arguments = {
            "action_id": ACTION,
            "expected_plan_id": PLAN,
            "expected_transaction_id": TRANSACTION,
            "expected_revision": 3,
            "confirmed": True,
        }
        arguments.update(overrides)
        result = self.service.assess_unlock(
            **arguments
        )
        for field in (
            "execution_authorized",
            "discard_authorized",
            "automatic_retry_allowed",
        ):
            self.assertIs(
                result[field],
                False,
            )
        for field in (
            "read_only",
            "manual_review_required",
            "requires_revalidation",
        ):
            self.assertIs(
                result[field],
                True,
            )
        self.manager.discard_interrupted_action.assert_not_called()
        self.manager.claim_action.assert_not_called()
        self.manager.complete_action.assert_not_called()
        self.manager.cancel_action.assert_not_called()
        return result
    def assert_blocked(self, result):
        self.assertIs(
            result["success"],
            False,
        )
        self.assertIs(
            result["eligible"],
            False,
        )
    def test_01_completed_eligible(self):
        result = self.invoke()
        self.assertIs(
            result["eligible"],
            True,
        )
        self.assertIs(
            result["trusted_verifier_used"],
            True,
        )
        self.assertEqual(
            self.verify.call_count,
            2,
        )
    def test_02_rolled_back_eligible(self):
        self.verification[
            "transaction_state"
        ] = "ROLLED_BACK"
        self.assertIs(
            self.invoke()["eligible"],
            True,
        )
    def test_03_confirmation_required(self):
        self.assert_blocked(
            self.invoke(confirmed=False)
        )
        self.verify.assert_not_called()
    def test_04_confirmation_strict(self):
        self.assert_blocked(
            self.invoke(confirmed=1)
        )
        self.verify.assert_not_called()
    def test_05_invalid_action(self):
        self.assert_blocked(
            self.invoke(action_id="invalid")
        )
        self.verify.assert_not_called()
    def test_06_invalid_plan(self):
        self.assert_blocked(
            self.invoke(
                expected_plan_id="invalid"
            )
        )
        self.verify.assert_not_called()
    def test_07_invalid_transaction(self):
        self.assert_blocked(
            self.invoke(
                expected_transaction_id="invalid"
            )
        )
        self.verify.assert_not_called()
    def test_08_invalid_revision(self):
        for value in (True, -1, "3", None):
            self.assert_blocked(
                self.invoke(
                    expected_revision=value
                )
            )
        self.verify.assert_not_called()
    def test_09_invalid_manager(self):
        with self.assertRaises(TypeError):
            service.InterruptedUnlockService(
                object()
            )
    def test_10_action_not_interrupted(self):
        for status in (
            None,
            "pending",
            "executing",
        ):
            self.manager.get_action_status.return_value = (
                status
            )
            self.assert_blocked(
                self.invoke()
            )
        self.verify.assert_not_called()
    def test_11_first_verification_failed(self):
        self.verification["success"] = False
        self.assert_blocked(
            self.invoke()
        )
        self.assertEqual(
            self.verify.call_count,
            1,
        )
    def test_12_second_verification_failed(self):
        second = deepcopy(
            self.verification
        )
        second["success"] = False
        self.verify.side_effect = [
            self.verification,
            second,
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_13_verification_changed(self):
        second = deepcopy(
            self.verification
        )
        second[
            "transaction_state"
        ] = "ROLLED_BACK"
        self.verify.side_effect = [
            self.verification,
            second,
        ]
        result = self.invoke()
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "verification_changed",
        )
    def test_14_revision_mismatch(self):
        self.verification[
            "transaction_revision"
        ] = 4
        self.assert_blocked(
            self.invoke()
        )
    def test_15_plan_binding_mismatch(self):
        self.verification[
            "plan_id"
        ] = "c" * 64
        self.assert_blocked(
            self.invoke()
        )
    def test_16_action_status_changed(self):
        self.manager.get_action_status.side_effect = [
            "interrupted",
            None,
        ]
        self.assert_blocked(
            self.invoke()
        )
    def test_17_verifier_exception(self):
        self.verify.side_effect = RuntimeError(
            "synthetic internal error"
        )
        result = self.invoke()
        self.assert_blocked(result)
        self.assertEqual(
            result["reason"],
            "trusted_verification_failed",
        )
        self.assertNotIn(
            "synthetic internal error",
            str(result),
        )
    def test_18_invalid_verifier_response(self):
        self.verify.side_effect = None
        self.verify.return_value = None
        self.assert_blocked(
            self.invoke()
        )
    def test_19_external_verification_rejected(self):
        with self.assertRaises(TypeError):
            self.invoke(
                verification=self.verification
            )
        self.verify.assert_not_called()
    def test_20_trusted_verifier_binding(self):
        result = self.invoke()
        self.assertIs(
            result["eligible"],
            True,
        )
        self.assertEqual(
            self.verify.call_count,
            2,
        )
        for invocation in self.verify.call_args_list:
            self.assertIs(
                invocation.args[0],
                self.service._resolver,
            )
            self.assertEqual(
                invocation.args[1:],
                (
                    ACTION,
                    PLAN,
                    TRANSACTION,
                ),
            )
            self.assertEqual(
                invocation.kwargs,
                {},
            )
if __name__ == "__main__":
    unittest.main()
