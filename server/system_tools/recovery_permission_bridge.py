
"""Internal bridge between protected actions and recovery execution.
This module is not a model tool or an HTTP endpoint.
Confirmation must be invoked exclusively by a trusted
application confirmation handler.
The existing PermissionManager instance must be reused.
"""
import copy
import re
import uuid
from permissions.permission_manager import PermissionManager
from system_tools import file_system as fs
from system_tools import recovery_planner as planner
from system_tools import recovery_integration as integration
BRIDGE_VERSION = 1
RECOVERY_ACTION = "execute_recovery_plan"
AUTHORIZATION_TTL_SECONDS = 300
def _valid_action_id(value):
    if type(value) is not str:
        return False
    try:
        parsed = uuid.UUID(value)
        return (
            parsed.version == 4
            and str(parsed) == value
        )
    except (ValueError, AttributeError, TypeError):
        return False
def _valid_plan_id(value):
    return (
        type(value) is str
        and re.fullmatch(
            r"[0-9a-f]{64}",
            value
        ) is not None
    )
def _fresh_plan(plan):
    submitted = copy.deepcopy(plan)
    if not planner.verify_plan_integrity(submitted):
        raise ValueError(
            "invalid_recovery_plan"
        )
    if submitted.get("actionable") is not True:
        raise ValueError(
            "recovery_plan_not_actionable"
        )
    result = planner.revalidate_recovery_plan(
        submitted
    )
    if not all(
        result.get(key) is True
        for key in (
            "success",
            "valid",
            "fresh",
            "actionable",
        )
    ):
        raise RuntimeError(
            "recovery_plan_revalidation_failed"
        )
    return submitted
def _validate_action(action):
    if action is None:
        raise ValueError(
            "recovery_action_not_found"
        )
    if action.tool_name != RECOVERY_ACTION:
        raise ValueError(
            "invalid_recovery_action_type"
        )
    if not _valid_action_id(action.action_id):
        raise ValueError(
            "invalid_recovery_action_id"
        )
    arguments = action.arguments
    if type(arguments) is not dict:
        raise ValueError(
            "invalid_recovery_arguments"
        )
    if set(arguments) != {
        "bridge_version",
        "plan_id",
        "transaction_id",
        "plan",
    }:
        raise ValueError(
            "invalid_recovery_arguments"
        )
    if (
        type(arguments["bridge_version"]) is not int
        or arguments["bridge_version"] != BRIDGE_VERSION
    ):
        raise ValueError(
            "unsupported_bridge_version"
        )
    plan = arguments["plan"]
    if not planner.verify_plan_integrity(plan):
        raise ValueError(
            "invalid_recovery_plan"
        )
    if plan.get("actionable") is not True:
        raise ValueError(
            "recovery_plan_not_actionable"
        )
    if not _valid_plan_id(arguments["plan_id"]):
        raise ValueError(
            "invalid_recovery_plan_id"
        )
    if (
        arguments["plan_id"] != plan["plan_id"]
        or arguments["transaction_id"]
        != plan["transaction_id"]
    ):
        raise ValueError(
            "recovery_action_binding_mismatch"
        )
    return copy.deepcopy(plan)
def _blocked(reason, action_id=None):
    return {
        "success": False,
        "reason": reason,
        "action_id": action_id,
        "execution_started": False,
        "authorization_consumed": False,
    }
class RecoveryPermissionBridge:
    def __init__(
        self,
        permission_manager: PermissionManager
    ):
        if not isinstance(
            permission_manager,
            PermissionManager
        ):
            raise TypeError(
                "invalid_permission_manager"
            )
        # Reuse the existing manager. Creating a second
        # manager could mark live actions interrupted.
        self._permissions = permission_manager
        # No authorization database is initialized here.
        # It is opened only during trusted confirmation.
    @fs._synchronized_quarantine
    def request_recovery(self, plan: dict):
        submitted = _fresh_plan(plan)
        arguments = {
            "bridge_version": BRIDGE_VERSION,
            "plan_id": submitted["plan_id"],
            "transaction_id": submitted["transaction_id"],
            "plan": submitted,
        }
        description = (
            "Confirmar recuperacao de transacao.\n"
            f"Transacao: {submitted['transaction_id']}\n"
            f"Operacao: {submitted['operation']}\n"
            f"Estrategia: {submitted['strategy']}\n"
            f"Origem: {submitted['source']}\n"
            f"Destino: {submitted['destination']}\n"
            f"Estado final: {submitted['target_state']}\n"
            f"Plano: {submitted['plan_id']}"
        )
        action = self._permissions.create_pending_action(
            tool_name=RECOVERY_ACTION,
            arguments=arguments,
            description=description,
        )
        return {
            "success": True,
            "status": "pending_confirmation",
            "action_id": action.action_id,
            "plan_id": submitted["plan_id"],
            "transaction_id": submitted["transaction_id"],
            "description": description,
            "execution_started": False,
            "authorization_created": False,
        }
    @fs._synchronized_quarantine
    def get_pending_recovery(self, action_id: str):
        if not _valid_action_id(action_id):
            return None
        action = self._permissions.get_pending_action(
            action_id
        )
        if (
            action is None
            or action.tool_name != RECOVERY_ACTION
        ):
            return None
        plan = _validate_action(action)
        return {
            "action_id": action.action_id,
            "plan_id": plan["plan_id"],
            "transaction_id": plan["transaction_id"],
            "description": action.description,
            "created_at": action.created_at,
            "plan": plan,
            "status": "pending_confirmation",
        }
    @fs._synchronized_quarantine
    def cancel_recovery(self, action_id: str):
        if not _valid_action_id(action_id):
            return False
        action = self._permissions.get_pending_action(
            action_id
        )
        if (
            action is None
            or action.tool_name != RECOVERY_ACTION
        ):
            return False
        # No recovery authorization exists at this stage.
        return self._permissions.cancel_action(
            action_id
        ) is True
    def _interrupt(self, action_id):
        try:
            changed = (
                self._permissions.mark_action_interrupted(
                    action_id
                )
            )
            if changed is True:
                return "interrupted"
            if (
                self._permissions.get_action_status(
                    action_id
                ) == "interrupted"
            ):
                return "interrupted"
        except Exception:
            pass
        return "unknown"
    @fs._synchronized_quarantine
    def confirm_recovery(
        self,
        action_id: str,
        expected_plan_id: str
    ):
        """Trusted confirmation entry point.
        Never register this method as an AI-callable tool.
        """
        if not _valid_action_id(action_id):
            return _blocked(
                "invalid_action_id"
            )
        if not _valid_plan_id(expected_plan_id):
            return _blocked(
                "invalid_plan_id",
                action_id
            )
        # Validate before claiming. Unrelated protected
        # actions must never be claimed by this bridge.
        try:
            pending = (
                self._permissions.get_pending_action(
                    action_id
                )
            )
            if (
                pending is None
                or pending.tool_name != RECOVERY_ACTION
            ):
                return _blocked(
                    "recovery_action_not_available",
                    action_id
                )
            plan = _validate_action(pending)
            if plan["plan_id"] != expected_plan_id:
                return _blocked(
                    "confirmation_plan_mismatch",
                    action_id
                )
            plan = _fresh_plan(plan)
        except Exception:
            return _blocked(
                "recovery_precondition_failed",
                action_id
            )
        service = None
        authorization_id = None
        claimed = False
        execution_attempted = False
        execution_result = None
        try:
            action = self._permissions.claim_action(
                action_id
            )
            if action is None:
                return _blocked(
                    "recovery_action_already_resolved",
                    action_id
                )
            claimed = True
            # Validate the actual claimed record again.
            claimed_plan = _validate_action(action)
            if (
                claimed_plan != plan
                or claimed_plan["plan_id"]
                != expected_plan_id
            ):
                raise RuntimeError(
                    "claimed_plan_mismatch"
                )
            plan = _fresh_plan(claimed_plan)
            if (
                self._permissions.get_action_status(
                    action_id
                ) != "executing"
            ):
                raise RuntimeError(
                    "action_claim_lost"
                )
            service = integration.RecoveryIntegration()
            authorization = (
                service.request_authorization(
                    plan,
                    ttl_seconds=AUTHORIZATION_TTL_SECONDS
                )
            )
            authorization_id = authorization[
                "authorization_id"
            ]
            if (
                authorization.get("state") != "PENDING"
                or authorization.get("plan_id")
                != plan["plan_id"]
                or authorization.get("transaction_id")
                != plan["transaction_id"]
            ):
                raise RuntimeError(
                    "authorization_binding_mismatch"
                )
            if (
                self._permissions.get_action_status(
                    action_id
                ) != "executing"
            ):
                raise RuntimeError(
                    "action_claim_lost"
                )
            approved = service.approve_authorization(
                authorization_id,
                plan
            )
            if approved is not True:
                raise RuntimeError(
                    "recovery_authorization_denied"
                )
            if (
                self._permissions.get_action_status(
                    action_id
                ) != "executing"
            ):
                raise RuntimeError(
                    "action_claim_lost"
                )
            execution_attempted = True
            execution_result = (
                service.execute_authorized_recovery(
                    plan,
                    authorization_id
                )
            )
            if type(execution_result) is not dict:
                raise RuntimeError(
                    "invalid_recovery_execution_result"
                )
            if (
                execution_result.get("success") is not True
                or execution_result.get(
                    "authorization_consumed"
                ) is not True
            ):
                raise RuntimeError(
                    "recovery_execution_unsuccessful"
                )
            completed = self._permissions.complete_action(
                action_id
            )
            if completed is not True:
                raise RuntimeError(
                    "permission_completion_failed"
                )
            # Do not expose the internal authorization ID
            # or arbitrary exception details.
            return {
                "success": True,
                "status": "confirmed",
                "action_id": action_id,
                "plan_id": plan["plan_id"],
                "transaction_id": plan["transaction_id"],
                "execution_started": True,
                "authorization_consumed": True,
                "target_state": plan["target_state"],
            }
        except Exception:
            cleanup_status = "not_created"
            if (
                service is not None
                and authorization_id is not None
            ):
                try:
                    service.cancel_authorization(
                        authorization_id
                    )
                    current = service.get_authorization(
                        authorization_id
                    )
                    if (
                        isinstance(current, dict)
                        and current.get("state") in {
                            "CANCELLED",
                            "EXPIRED",
                            "CONSUMED",
                        }
                    ):
                        cleanup_status = current["state"]
                    else:
                        cleanup_status = "unknown"
                except Exception:
                    cleanup_status = "unknown"
            permission_status = "unknown"
            if claimed:
                permission_status = self._interrupt(
                    action_id
                )
            consumed = None
            if cleanup_status == "CONSUMED":
                consumed = True
            elif cleanup_status in {
                "CANCELLED",
                "EXPIRED",
                "not_created",
            }:
                consumed = False
            # If execution was attempted and its outcome
            # cannot be verified, do not report False.
            execution_started = (
                None if execution_attempted else False
            )
            if isinstance(execution_result, dict):
                reported = execution_result.get(
                    "execution_started"
                )
                if type(reported) is bool:
                    execution_started = reported
                if execution_result.get(
                    "authorization_consumed"
                ) is True:
                    consumed = True
            return {
                "success": False,
                "reason": "recovery_confirmation_failed",
                "status": permission_status,
                "action_id": action_id,
                "execution_attempted": execution_attempted,
                "execution_started": execution_started,
                "authorization_consumed": consumed,
                "authorization_cleanup": cleanup_status,
                "manual_review_required": True,
            }
