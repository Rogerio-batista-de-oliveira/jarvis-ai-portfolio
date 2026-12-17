
"""Read-only eligibility policy for interrupted recovery.
This module does not grant authorization, execute recovery,
discard pending actions, or modify persistent storage.
Verification results must originate from a trusted internal
verifier. A caller-supplied dictionary is not proof of safety.
"""
import re
from uuid import UUID
UNLOCK_POLICY_VERSION = 1
TERMINAL_STATES = frozenset({
    "COMPLETED",
    "ROLLED_BACK",
})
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
    if len(value) != 36:
        return False
    try:
        parsed = UUID(value)
        return (
            parsed.version == 4
            and str(parsed) == value
        )
    except (ValueError, AttributeError):
        return False
def evaluate_unlock_eligibility(
    verification,
    *,
    expected_action_id,
    expected_plan_id,
    expected_transaction_id,
    expected_revision,
    confirmed=False,
):
    result = {
        "success": False,
        "eligible": False,
        "policy_version": UNLOCK_POLICY_VERSION,
        "read_only": True,
        "execution_authorized": False,
        "discard_authorized": False,
        "automatic_retry_allowed": False,
        "manual_review_required": True,
        "requires_revalidation": True,
        "reason": "unlock_eligibility_blocked",
    }
    def blocked(reason):
        result["reason"] = reason
        return result
    if confirmed is not True:
        return blocked(
            "explicit_confirmation_required"
        )
    if not _valid_action_id(
        expected_action_id
    ):
        return blocked(
            "invalid_action_identifier"
        )
    if not _valid_hex(
        expected_plan_id,
        64,
    ):
        return blocked(
            "invalid_plan_identifier"
        )
    if not _valid_hex(
        expected_transaction_id,
        32,
    ):
        return blocked(
            "invalid_transaction_identifier"
        )
    if (
        type(expected_revision) is not int
        or expected_revision < 0
    ):
        return blocked(
            "invalid_expected_revision"
        )
    if type(verification) is not dict:
        return blocked(
            "invalid_verification_result"
        )
    version = verification.get(
        "verification_version"
    )
    if type(version) is not int or version != 1:
        return blocked(
            "unsupported_verification_version"
        )
    required_true = (
        "success",
        "physical_state_verified",
        "metadata_verified",
        "authorization_verified",
        "terminal_state_verified",
        "read_only",
        "manual_review_required",
    )
    for field in required_true:
        if verification.get(field) is not True:
            return blocked(
                "incomplete_terminal_verification"
            )
    required_false = (
        "execution_authorized",
        "discard_authorized",
        "automatic_retry_allowed",
    )
    for field in required_false:
        if verification.get(field) is not False:
            return blocked(
                "unsafe_verification_contract"
            )
    if verification.get(
        "action_id"
    ) != expected_action_id:
        return blocked(
            "action_binding_mismatch"
        )
    if verification.get(
        "plan_id"
    ) != expected_plan_id:
        return blocked(
            "plan_binding_mismatch"
        )
    if verification.get(
        "transaction_id"
    ) != expected_transaction_id:
        return blocked(
            "transaction_binding_mismatch"
        )
    revision = verification.get(
        "transaction_revision"
    )
    if (
        type(revision) is not int
        or revision != expected_revision
    ):
        return blocked(
            "transaction_revision_mismatch"
        )
    state = verification.get(
        "transaction_state"
    )
    if (
        type(state) is not str
        or state not in TERMINAL_STATES
    ):
        return blocked(
            "nonterminal_transaction"
        )
    result.update({
        "success": True,
        "eligible": True,
        "action_id": expected_action_id,
        "plan_id": expected_plan_id,
        "transaction_id": expected_transaction_id,
        "transaction_revision": revision,
        "transaction_state": state,
        "reason":
            "eligible_for_review_and_revalidation",
    })
    return result
