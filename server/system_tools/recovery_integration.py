
"""Trusted local recovery authorization integration.
This module connects the persistent authorization manager
to the recovery executor.
It does not expose HTTP endpoints, register AI tools,
automatically approve requests or execute recovery
during import.
"""
import copy
import re
from system_tools import file_system as fs
from system_tools import recovery_authorization as authorization
from system_tools import recovery_executor as executor
from system_tools import recovery_planner as planner
INTEGRATION_VERSION = 1
def _valid_authorization_id(value):
    return (
        type(value) is str
        and re.fullmatch(
            r"[0-9a-f]{64}",
            value
        ) is not None
    )
def _validated_plan(plan):
    if type(plan) is not dict:
        raise ValueError("invalid_recovery_plan")
    submitted = copy.deepcopy(plan)
    if not planner.verify_plan_integrity(submitted):
        raise ValueError("invalid_plan_integrity")
    if submitted.get("actionable") is not True:
        raise ValueError("plan_not_actionable")
    identifier = submitted.get("transaction_id")
    if (
        type(identifier) is not str
        or re.fullmatch(
            r"[0-9a-f]{32}",
            identifier
        ) is None
    ):
        raise ValueError("invalid_transaction_identifier")
    return submitted
def _require_fresh_plan(plan):
    submitted = _validated_plan(plan)
    checked = planner.revalidate_recovery_plan(
        submitted
    )
    if not all(
        checked.get(field) is True
        for field in (
            "success",
            "valid",
            "fresh",
            "actionable",
        )
    ):
        raise RuntimeError(
            "plan_revalidation_failed"
        )
    return submitted
def _blocked_result(reason):
    return {
        "success": False,
        "reason": reason,
        "authorization_consumed": False,
        "execution_started": False,
        "steps_completed": 0,
        "steps": [],
    }
class RecoveryIntegration:
    """Trusted backend facade for authorized recovery.
    Approval must be called only after a trusted
    user confirmation.
    This class does not authenticate users.
    """
    def __init__(self):
        self._manager = (
            authorization.RecoveryAuthorizationManager()
        )
    @fs._synchronized_quarantine
    def request_authorization(
        self,
        plan: dict,
        ttl_seconds: int = authorization.DEFAULT_TTL_SECONDS
    ) -> dict:
        submitted = _require_fresh_plan(plan)
        record = self._manager.create_authorization(
            submitted,
            ttl_seconds=ttl_seconds
        )
        return record
    @fs._synchronized_quarantine
    def approve_authorization(
        self,
        authorization_id: str,
        plan: dict
    ) -> bool:
        if not _valid_authorization_id(
            authorization_id
        ):
            return False
        try:
            submitted = _require_fresh_plan(plan)
            approved = (
                self._manager.approve_authorization(
                    authorization_id,
                    submitted
                )
            )
            return approved is True
        except Exception:
            return False
    def cancel_authorization(
        self,
        authorization_id: str
    ) -> bool:
        if not _valid_authorization_id(
            authorization_id
        ):
            return False
        try:
            cancelled = (
                self._manager.cancel_authorization(
                    authorization_id
                )
            )
            return cancelled is True
        except Exception:
            return False
    def get_authorization(
        self,
        authorization_id: str
    ) -> dict | None:
        if not _valid_authorization_id(
            authorization_id
        ):
            return None
        # Database errors are deliberately propagated.
        # An unavailable database must not be confused
        # with an unknown authorization.
        return self._manager.get_authorization(
            authorization_id
        )
    @fs._synchronized_quarantine
    def execute_authorized_recovery(
        self,
        plan: dict,
        authorization_id: str
    ) -> dict:
        if not _valid_authorization_id(
            authorization_id
        ):
            return _blocked_result(
                "invalid_authorization_identifier"
            )
        try:
            submitted = _require_fresh_plan(plan)
        except ValueError as error:
            return _blocked_result(
                str(error)
            )
        except Exception:
            return _blocked_result(
                "plan_revalidation_failed"
            )
        try:
            record = self._manager.get_authorization(
                authorization_id
            )
        except Exception:
            return _blocked_result(
                "authorization_storage_unavailable"
            )
        if record is None:
            return _blocked_result(
                "authorization_not_found"
            )
        if (
            record.get("authorization_id")
            != authorization_id
            or record.get("plan_id")
            != submitted["plan_id"]
            or record.get("transaction_id")
            != submitted["transaction_id"]
        ):
            return _blocked_result(
                "authorization_binding_mismatch"
            )
        if record.get("state") != "APPROVED":
            return _blocked_result(
                "authorization_not_approved"
            )
        # The preliminary checks above are not the
        # authorization decision.
        #
        # The executor must call the real persistent
        # manager, which atomically consumes the
        # authorization inside its SQLite transaction.
        #
        # No caller-supplied callback is accepted.
        return executor.execute_recovery_plan(
            submitted,
            authorization_id=authorization_id,
            consume_authorization=(
                self._manager.consume_authorization
            )
        )
