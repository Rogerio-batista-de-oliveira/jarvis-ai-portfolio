
import unittest
from copy import deepcopy
from system_tools.interrupted_unlock_policy import (
    evaluate_unlock_eligibility,
)
ACTION = "12345678-1234-4234-8234-123456789abc"
PLAN = "a" * 64
TRANSACTION = "b" * 32
class InterruptedUnlockPolicyTests(
    unittest.TestCase
):
    def setUp(self):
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
    def invoke(self, **overrides):
        arguments = {
            "expected_action_id": ACTION,
            "expected_plan_id": PLAN,
            "expected_transaction_id": TRANSACTION,
            "expected_revision": 3,
            "confirmed": True,
        }
        arguments.update(overrides)
        result = evaluate_unlock_eligibility(
            self.verification,
            **arguments,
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
        self.assertIs(
            self.invoke()["eligible"],
            True,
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
    def test_04_confirmation_strict_boolean(self):
        for value in (1, "true", None, [], {}):
            with self.subTest(value=value):
                self.assert_blocked(
                    self.invoke(confirmed=value)
                )
    def test_05_invalid_action(self):
        self.assert_blocked(
            self.invoke(
                expected_action_id="invalid"
            )
        )
    def test_06_invalid_plan(self):
        self.assert_blocked(
            self.invoke(
                expected_plan_id="invalid"
            )
        )
    def test_07_invalid_transaction(self):
        self.assert_blocked(
            self.invoke(
                expected_transaction_id="invalid"
            )
        )
    def test_08_invalid_revision(self):
        for value in (-1, True, "3", None):
            with self.subTest(value=value):
                self.assert_blocked(
                    self.invoke(
                        expected_revision=value
                    )
                )
    def test_09_invalid_verification(self):
        for value in (None, [], "verified", True):
            with self.subTest(value=value):
                self.verification = value
                self.assert_blocked(
                    self.invoke()
                )
    def test_10_invalid_version(self):
        for value in (0, 2, True, "1"):
            with self.subTest(value=value):
                self.verification[
                    "verification_version"
                ] = value
                self.assert_blocked(
                    self.invoke()
                )
    def test_11_failed_verification(self):
        self.verification["success"] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_12_physical_verification_required(self):
        self.verification[
            "physical_state_verified"
        ] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_13_metadata_verification_required(self):
        self.verification[
            "metadata_verified"
        ] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_14_authorization_verification_required(self):
        self.verification[
            "authorization_verified"
        ] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_15_terminal_verification_required(self):
        self.verification[
            "terminal_state_verified"
        ] = False
        self.assert_blocked(
            self.invoke()
        )
    def test_16_unsafe_verification_flags(self):
        baseline = deepcopy(
            self.verification
        )
        for field in (
            "execution_authorized",
            "discard_authorized",
            "automatic_retry_allowed",
        ):
            for value in (True, 0, None):
                with self.subTest(
                    field=field,
                    value=value,
                ):
                    self.verification = deepcopy(
                        baseline
                    )
                    self.verification[field] = value
                    self.assert_blocked(
                        self.invoke()
                    )
    def test_17_action_binding(self):
        self.verification[
            "action_id"
        ] = "87654321-4321-4321-8321-abcdef123456"
        self.assert_blocked(
            self.invoke()
        )
    def test_18_plan_binding(self):
        self.verification[
            "plan_id"
        ] = "c" * 64
        self.assert_blocked(
            self.invoke()
        )
    def test_19_transaction_binding(self):
        self.verification[
            "transaction_id"
        ] = "d" * 32
        self.assert_blocked(
            self.invoke()
        )
    def test_20_revision_binding(self):
        self.verification[
            "transaction_revision"
        ] = 4
        self.assert_blocked(
            self.invoke()
        )
    def test_21_nonterminal_states(self):
        for state in (
            "PREPARED",
            "FILE_MOVED",
            "METADATA_COMMITTED",
            "RECOVERY_REQUIRED",
            None,
            [],
        ):
            with self.subTest(state=state):
                self.verification[
                    "transaction_state"
                ] = state
                self.assert_blocked(
                    self.invoke()
                )
    def test_22_missing_fields(self):
        baseline = deepcopy(
            self.verification
        )
        for field in baseline:
            with self.subTest(field=field):
                self.verification = deepcopy(
                    baseline
                )
                del self.verification[field]
                self.assert_blocked(
                    self.invoke()
                )
    def test_23_strict_verification_flags(self):
        baseline = deepcopy(
            self.verification
        )
        for field in (
            "success",
            "physical_state_verified",
            "metadata_verified",
            "authorization_verified",
            "terminal_state_verified",
            "read_only",
            "manual_review_required",
        ):
            with self.subTest(field=field):
                self.verification = deepcopy(
                    baseline
                )
                self.verification[field] = 1
                self.assert_blocked(
                    self.invoke()
                )
    def test_24_read_only_repeatability(self):
        before = deepcopy(
            self.verification
        )
        first = self.invoke()
        second = self.invoke()
        self.assertEqual(
            first,
            second,
        )
        self.assertEqual(
            self.verification,
            before,
        )
        self.assertIs(
            first["eligible"],
            True,
        )
if __name__ == "__main__":
    unittest.main()
