
"""Trusted internal eligibility service.
This service obtains verification directly from the
internal recovery verifier. It never accepts externally
supplied verification results.
No authorization, discard, retry or recovery execution
is performed by this module.
"""
from copy import deepcopy
from permissions.permission_manager import (
    PermissionManager,
)
from system_tools import file_system as fs
from system_tools import transaction_journal as journal
from system_tools import interrupted_recovery as recovery
from system_tools import interrupted_state_verification as verifier
from system_tools import interrupted_unlock_policy as policy
UNLOCK_SERVICE_VERSION = 1
def _blocked(reason):
    return {
        "success": False,
        "eligible": False,
        "service_version": UNLOCK_SERVICE_VERSION,
        "trusted_verifier_used": False,
        "read_only": True,
        "execution_authorized": False,
        "discard_authorized": False,
        "automatic_retry_allowed": False,
        "manual_review_required": True,
        "requires_revalidation": True,
        "reason": reason,
    }
class InterruptedUnlockService:
    def __init__(self, permission_manager):
        if not isinstance(
            permission_manager,
            PermissionManager,
        ):
            raise TypeError(
                "invalid_permission_manager"
            )
        self._permissions = permission_manager
        self._resolver = (
            recovery.InterruptedRecoveryResolver(
                permission_manager
            )
        )
    @fs._synchronized_quarantine
    def assess_unlock(
        self,
        action_id,
        expected_plan_id,
        expected_transaction_id,
        expected_revision,
        *,
        confirmed=False,
    ):
        if confirmed is not True:
            return _blocked(
                "explicit_confirmation_required"
            )
        if not policy._valid_action_id(
            action_id
        ):
            return _blocked(
                "invalid_action_identifier"
            )
        if not policy._valid_hex(
            expected_plan_id,
            64,
        ):
            return _blocked(
                "invalid_plan_identifier"
            )
        if not policy._valid_hex(
            expected_transaction_id,
            32,
        ):
            return _blocked(
                "invalid_transaction_identifier"
            )
        if (
            type(expected_revision) is not int
            or expected_revision < 0
        ):
            return _blocked(
                "invalid_expected_revision"
            )
        try:
            with journal._JOURNAL_LOCK:
                if self._permissions.get_action_status(
                    action_id
                ) != "interrupted":
                    return _blocked(
                        "action_not_interrupted"
                    )
                first = deepcopy(
                    verifier.verify_interrupted_terminal_state(
                        self._resolver,
                        action_id,
                        expected_plan_id,
                        expected_transaction_id,
                    )
                )
                arguments = {
                    "expected_action_id": action_id,
                    "expected_plan_id": expected_plan_id,
                    "expected_transaction_id":
                        expected_transaction_id,
                    "expected_revision": expected_revision,
                    "confirmed": True,
                }
                first_policy = (
                    policy.evaluate_unlock_eligibility(
                        first,
                        **arguments,
                    )
                )
                if (
                    first_policy.get("success") is not True
                    or first_policy.get("eligible") is not True
                ):
                    return _blocked(
                        "initial_verification_rejected"
                    )
                second = deepcopy(
                    verifier.verify_interrupted_terminal_state(
                        self._resolver,
                        action_id,
                        expected_plan_id,
                        expected_transaction_id,
                    )
                )
                second_policy = (
                    policy.evaluate_unlock_eligibility(
                        second,
                        **arguments,
                    )
                )
                if (
                    second_policy.get("success") is not True
                    or second_policy.get("eligible") is not True
                ):
                    return _blocked(
                        "revalidation_rejected"
                    )
                if (
                    first != second
                    or first_policy != second_policy
                ):
                    return _blocked(
                        "verification_changed"
                    )
                if self._permissions.get_action_status(
                    action_id
                ) != "interrupted":
                    return _blocked(
                        "action_status_changed"
                    )
                result = _blocked(
                    "eligible_for_final_review"
                )
                result.update({
                    "success": True,
                    "eligible": True,
                    "trusted_verifier_used": True,
                    "action_id": action_id,
                    "plan_id": expected_plan_id,
                    "transaction_id":
                        expected_transaction_id,
                    "transaction_revision":
                        expected_revision,
                    "transaction_state":
                        second_policy["transaction_state"],
                })
                return result
        except Exception:
            return _blocked(
                "trusted_verification_failed"
            )

    @fs._synchronized_quarantine
    def resolve_interrupted_action(
        self,
        action_id,
        expected_plan_id,
        expected_transaction_id,
        expected_revision,
        *,
        confirmed=False,
    ):
        """Resolve a verified terminal recovery action.
        Never execute or retry the original operation.
        The audit and removal share one SQLite transaction.
        This method is internal and must not be exposed
        directly as a model tool.
        """
        from contextlib import closing
        from permissions import recovery_unlock_storage as storage
        result = {
            "success": False,
            "resolved": False,
            "committed": False,
            "read_only": False,
            "execution_authorized": False,
            "automatic_retry_allowed": False,
            "manual_review_required": True,
            "reason": "resolution_blocked",
        }
        if confirmed is not True:
            result["reason"] = (
                "explicit_confirmation_required"
            )
            return result
        if (
            not policy._valid_action_id(action_id)
            or not policy._valid_hex(
                expected_plan_id, 64
            )
            or not policy._valid_hex(
                expected_transaction_id, 32
            )
            or type(expected_revision) is not int
            or not 0 <= expected_revision <= 9223372036854775807
        ):
            result["reason"] = (
                "invalid_resolution_binding"
            )
            return result
        commit_invoked = False
        try:
            with journal._JOURNAL_LOCK:
                with closing(
                    self._permissions._connect()
                ) as connection:
                    if connection.in_transaction:
                        return result
                    connection.execute(
                        "PRAGMA trusted_schema = OFF"
                    )
                    connection.execute(
                        "PRAGMA synchronous = FULL"
                    )
                    row = storage._read_row(
                        connection,
                        action_id,
                    )
                    if (
                        row is None
                        or row.get("status")
                        != "interrupted"
                        or row.get("tool_name")
                        != storage.bridge.RECOVERY_ACTION
                    ):
                        result["reason"] = (
                            "interrupted_recovery_not_found"
                        )
                        return result
                    row = deepcopy(row)
                    first = self.assess_unlock(
                        action_id,
                        expected_plan_id,
                        expected_transaction_id,
                        expected_revision,
                        confirmed=True,
                    )
                    if (
                        type(first) is not dict
                        or first.get("success") is not True
                        or first.get("eligible") is not True
                        or first.get(
                            "trusted_verifier_used"
                        ) is not True
                        or first.get("action_id")
                        != action_id
                        or first.get("plan_id")
                        != expected_plan_id
                        or first.get("transaction_id")
                        != expected_transaction_id
                        or type(
                            first.get("transaction_revision")
                        ) is not int
                        or first.get("transaction_revision")
                        != expected_revision
                        or first.get("transaction_state")
                        not in storage.TERMINAL_STATES
                        or first.get("read_only") is not True
                        or first.get("execution_authorized")
                        is not False
                        or first.get("discard_authorized")
                        is not False
                        or first.get("automatic_retry_allowed")
                        is not False
                    ):
                        result["reason"] = (
                            "trusted_eligibility_required"
                        )
                        return result
                    first = deepcopy(first)
                    terminal_state = first[
                        "transaction_state"
                    ]
                    storage._validate_row(
                        row,
                        action_id,
                        expected_plan_id,
                        expected_transaction_id,
                        expected_revision,
                        terminal_state,
                    )
                    record = journal.load_transaction(
                        expected_transaction_id
                    )
                    if (
                        record["transaction_id"]
                        != expected_transaction_id
                        or record["version"] != 2
                        or record["state"] != terminal_state
                        or record["revision"]
                        != expected_revision
                    ):
                        result["reason"] = (
                            "terminal_transaction_changed"
                        )
                        return result
                    record = deepcopy(record)
                    metadata = deepcopy(
                        fs._load_validated_quarantine_metadata()
                    )
                    authorization_snapshot = deepcopy(
                        recovery._read_authorizations(
                            expected_transaction_id
                        )
                    )
                    if (
                        authorization_snapshot is None
                        or authorization_snapshot[
                            "clock_rollback_detected"
                        ] is not False
                        or any(
                            item["state"]
                            in recovery.ACTIVE_STATES
                            for item in authorization_snapshot[
                                "records"
                            ]
                        )
                    ):
                        result["reason"] = (
                            "authorization_review_required"
                        )
                        return result
                    second = self.assess_unlock(
                        action_id,
                        expected_plan_id,
                        expected_transaction_id,
                        expected_revision,
                        confirmed=True,
                    )
                    if (
                        second != first
                        or journal.load_transaction(
                            expected_transaction_id
                        ) != record
                        or fs._load_validated_quarantine_metadata()
                        != metadata
                        or recovery._read_authorizations(
                            expected_transaction_id
                        ) != authorization_snapshot
                        or storage._read_row(
                            connection,
                            action_id,
                        ) != row
                    ):
                        result["reason"] = (
                            "resolution_snapshot_changed"
                        )
                        return result
                    commit_invoked = True
                    committed = (
                        storage._commit_verified_resolution(
                            connection,
                            row,
                            action_id=action_id,
                            plan_id=expected_plan_id,
                            transaction_id=expected_transaction_id,
                            transaction_revision=expected_revision,
                            transaction_state=terminal_state,
                        )
                    )
                    if type(committed) is not dict:
                        result["committed"] = None
                        result["reason"] = (
                            "resolution_outcome_requires_review"
                        )
                        return result
                    commit_state = committed.get(
                        "committed"
                    )
                    result["committed"] = (
                        commit_state
                        if commit_state is True
                        or commit_state is False
                        else None
                    )
                    if (
                        committed.get("success") is not True
                        or commit_state is not True
                        or committed.get("action_id")
                        != action_id
                        or committed.get("plan_id")
                        != expected_plan_id
                        or committed.get("transaction_id")
                        != expected_transaction_id
                        or committed.get("transaction_revision")
                        != expected_revision
                        or committed.get("transaction_state")
                        != terminal_state
                    ):
                        result["reason"] = (
                            "resolution_outcome_requires_review"
                        )
                        return result
                    result.update({
                        "success": True,
                        "resolved": True,
                        "committed": True,
                        "action_id": action_id,
                        "plan_id": expected_plan_id,
                        "transaction_id":
                            expected_transaction_id,
                        "transaction_revision":
                            expected_revision,
                        "transaction_state":
                            terminal_state,
                        "manual_review_required": False,
                        "reason":
                            "interrupted_action_resolved",
                    })
                    return result
        except Exception:
            result["success"] = False
            result["resolved"] = False
            result["manual_review_required"] = True
            if (
                commit_invoked
                and result["committed"] is not True
            ):
                result["committed"] = None
            result["reason"] = (
                "resolution_outcome_requires_review"
            )
            return result
