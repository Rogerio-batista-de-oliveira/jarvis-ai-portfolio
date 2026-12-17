"""Dedicated recovery API routes.
This router must only be mounted on an authenticated
application using the shared conversation lock.
Importing this module does not execute recovery,
initialize authorization storage or start a server.
"""
import hmac
import re
from functools import wraps
from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, StringConstraints
from system_tools import transaction_recovery
from system_tools import recovery_planner
from system_tools.recovery_permission_bridge import (
    RecoveryPermissionBridge,
)
RECOVERY_ROUTER_VERSION = 1
RECOVERY_PREFIX = "/recovery"
TRANSACTION_PATTERN = r"[0-9a-f]{32}"
PLAN_PATTERN = r"[0-9a-f]{64}"
TransactionIdentifier = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=32,
        max_length=32,
        pattern=r"^[0-9a-f]{32}$",
    ),
]
PlanIdentifier = Annotated[
    str,
    StringConstraints(
        strict=True,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    ),
]
class RecoveryPlanRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )
    transaction_id: TransactionIdentifier
class RecoveryAuthorizationRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )
    transaction_id: TransactionIdentifier
    plan_id: PlanIdentifier
class RecoveryConfirmationRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )
    plan_id: PlanIdentifier
def _fail(status, reason):
    raise HTTPException(
        status_code=status,
        detail=reason,
        headers={
            "Cache-Control": "no-store",
        },
    )
def _valid_transaction_id(value):
    return (
        type(value) is str
        and re.fullmatch(
            TRANSACTION_PATTERN,
            value,
        ) is not None
    )
def _valid_plan_id(value):
    return (
        type(value) is str
        and re.fullmatch(
            PLAN_PATTERN,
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
    except (ValueError, TypeError):
        return False
def _require_transaction_id(value):
    if not _valid_transaction_id(value):
        _fail(
            400,
            "invalid_transaction_identifier",
        )
def _require_action_id(value):
    if not _valid_action_id(value):
        _fail(
            400,
            "invalid_recovery_request_identifier",
        )
def _safe_endpoint(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except HTTPException:
            raise
        except Exception:
            _fail(
                500,
                "recovery_operation_failed",
            )
    return wrapped
def _no_store(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"
def _require_mapping(value):
    if type(value) is not dict:
        _fail(
            500,
            "invalid_recovery_service_response",
        )
    return value
def _public_diagnosis(result):
    result = _require_mapping(result)
    allowed = (
        "transaction_id",
        "operation",
        "state",
        "decision",
        "reason",
        "source_status",
        "destination_status",
        "metadata_status",
    )
    public = {
        key: result[key]
        for key in allowed
        if key in result
    }
    public["read_only"] = True
    public["execution_authorized"] = False
    return public
def _public_report(result):
    result = _require_mapping(result)
    allowed = (
        "complete",
        "recovery_required",
        "safe_to_continue",
        "terminal_count",
        "pending_count",
        "artifact_count",
        "blocked_count",
        "detail_count",
        "limit",
        "truncated",
        "counts",
    )
    public = {
        key: result[key]
        for key in allowed
        if key in result
    }
    transactions = result.get(
        "transactions"
    )
    if type(transactions) is not list:
        _fail(
            500,
            "invalid_diagnostic_report",
        )
    public["transactions"] = [
        _public_diagnosis(item)
        for item in transactions
    ]
    public["success"] = (
        result.get("success") is True
    )
    public["read_only"] = True
    public["execution_authorized"] = False
    return public
def _public_plan(plan):
    plan = _require_mapping(plan)
    if (
        recovery_planner.verify_plan_integrity(
            plan
        ) is not True
    ):
        _fail(
            500,
            "invalid_recovery_plan",
        )
    if not _valid_plan_id(
        plan.get("plan_id")
    ):
        _fail(
            500,
            "invalid_recovery_plan",
        )
    if not _valid_transaction_id(
        plan.get("transaction_id")
    ):
        _fail(
            500,
            "invalid_recovery_plan",
        )
    allowed = (
        "plan_version",
        "plan_id",
        "transaction_id",
        "operation",
        "expected_state",
        "expected_revision",
        "source",
        "destination",
        "decision",
        "strategy",
        "reason",
        "target_state",
        "actionable",
        "requires_confirmation",
        "requires_revalidation",
    )
    public = {
        key: plan[key]
        for key in allowed
        if key in plan
    }
    public["read_only"] = True
    public["execution_authorized"] = False
    return public
def _generate_plan(transaction_id):
    _require_transaction_id(
        transaction_id
    )
    result = _require_mapping(
        recovery_planner.create_recovery_plan(
            transaction_id
        )
    )
    if result.get("success") is not True:
        _fail(
            409,
            "recovery_plan_unavailable",
        )
    plan = _require_mapping(
        result.get("plan")
    )
    _public_plan(plan)
    if (
        plan.get("transaction_id")
        != transaction_id
    ):
        _fail(
            500,
            "recovery_plan_binding_failed",
        )
    return plan
def _public_pending(result, expected_id=None):
    result = _require_mapping(result)
    action_id = result.get("action_id")
    plan_id = result.get("plan_id")
    transaction_id = result.get("transaction_id")
    if not _valid_action_id(action_id):
        _fail(
            500,
            "invalid_recovery_request",
        )
    if (
        expected_id is not None
        and action_id != expected_id
    ):
        _fail(
            500,
            "recovery_request_binding_failed",
        )
    if not _valid_plan_id(plan_id):
        _fail(
            500,
            "invalid_recovery_request",
        )
    if not _valid_transaction_id(
        transaction_id
    ):
        _fail(
            500,
            "invalid_recovery_request",
        )
    public = {
        "success": True,
        "status": "pending_confirmation",
        "action_id": action_id,
        "plan_id": plan_id,
        "transaction_id": transaction_id,
        "execution_started": False,
        "execution_authorized": False,
    }
    if "plan" in result:
        plan = _public_plan(
            result["plan"]
        )
        if (
            plan["plan_id"] != plan_id
            or plan["transaction_id"]
            != transaction_id
        ):
            _fail(
                500,
                "recovery_request_binding_failed",
            )
        public["plan"] = plan
    return public
def create_recovery_router(
    permission_manager,
    conversation_lock,
):
    """Create routes using the application's shared lock.
    The caller must mount the router behind the existing
    LocalAPIAuthenticationMiddleware.
    """
    if not callable(conversation_lock):
        raise TypeError(
            "invalid_conversation_lock"
        )
    bridge = RecoveryPermissionBridge(
        permission_manager
    )
    router = APIRouter(
        prefix=RECOVERY_PREFIX,
        tags=["Recovery"],
    )
    @router.get("/diagnostics")
    @_safe_endpoint
    @conversation_lock
    def diagnostics(
        response: Response,
        limit: Annotated[
            int,
            Query(ge=1, le=1000),
        ] = 100,
    ):
        _no_store(response)
        result = (
            transaction_recovery
            .diagnose_pending_transactions(
                limit=limit
            )
        )
        return _public_report(result)
    @router.get(
        "/transactions/{transaction_id}"
    )
    @_safe_endpoint
    @conversation_lock
    def transaction_diagnostics(
        transaction_id: str,
        response: Response,
    ):
        _no_store(response)
        _require_transaction_id(
            transaction_id
        )
        result = _require_mapping(
            transaction_recovery
            .diagnose_transaction(
                transaction_id
            )
        )
        if (
            result.get("transaction_id")
            != transaction_id
        ):
            _fail(
                409,
                "transaction_diagnosis_unavailable",
            )
        public = _public_diagnosis(result)
        public["success"] = (
            result.get("success") is True
        )
        return public
    @router.post("/plans")
    @_safe_endpoint
    @conversation_lock
    def generate_plan(
        request: RecoveryPlanRequest,
        response: Response,
    ):
        _no_store(response)
        plan = _generate_plan(
            request.transaction_id
        )
        return {
            "success": True,
            "read_only": True,
            "execution_authorized": False,
            "plan": _public_plan(plan),
        }
    @router.post(
        "/requests",
        status_code=201,
    )
    @_safe_endpoint
    @conversation_lock
    def request_recovery(
        request: RecoveryAuthorizationRequest,
        response: Response,
    ):
        _no_store(response)
        plan = _generate_plan(
            request.transaction_id
        )
        if plan.get("actionable") is not True:
            _fail(
                409,
                "recovery_plan_not_actionable",
            )
        if not hmac.compare_digest(
            plan["plan_id"],
            request.plan_id,
        ):
            _fail(
                409,
                "recovery_plan_changed",
            )
        result = _require_mapping(
            bridge.request_recovery(
                plan
            )
        )
        if result.get("success") is not True:
            _fail(
                409,
                "recovery_request_blocked",
            )
        if (
            result.get("plan_id")
            != plan["plan_id"]
            or result.get("transaction_id")
            != plan["transaction_id"]
        ):
            _fail(
                500,
                "recovery_request_binding_failed",
            )
        return _public_pending(result)
    @router.get(
        "/requests/{action_id}"
    )
    @_safe_endpoint
    @conversation_lock
    def get_recovery_request(
        action_id: str,
        response: Response,
    ):
        _no_store(response)
        _require_action_id(action_id)
        result = bridge.get_pending_recovery(
            action_id
        )
        if result is None:
            _fail(
                404,
                "recovery_request_not_found",
            )
        result = _require_mapping(result)
        if result.get("success") is False:
            _fail(
                404,
                "recovery_request_not_found",
            )
        return _public_pending(
            result,
            expected_id=action_id,
        )
    @router.post(
        "/requests/{action_id}/confirm"
    )
    @_safe_endpoint
    @conversation_lock
    def confirm_recovery(
        action_id: str,
        request: RecoveryConfirmationRequest,
        response: Response,
    ):
        _no_store(response)
        _require_action_id(action_id)
        pending = bridge.get_pending_recovery(
            action_id
        )
        if pending is None:
            _fail(
                404,
                "recovery_request_not_found",
            )
        pending = _require_mapping(pending)
        if pending.get("success") is False:
            _fail(
                404,
                "recovery_request_not_found",
            )
        public = _public_pending(
            pending,
            expected_id=action_id,
        )
        if not hmac.compare_digest(
            public["plan_id"],
            request.plan_id,
        ):
            _fail(
                409,
                "recovery_plan_mismatch",
            )
        try:
            result = _require_mapping(
                bridge.confirm_recovery(
                    action_id,
                    request.plan_id,
                )
            )
        except Exception:
            _fail(
                500,
                "recovery_outcome_requires_review",
            )
        if result.get("success") is not True:
            response.status_code = 409
            return {
                "success": False,
                "status": "recovery_not_confirmed",
                "manual_review_required": True,
                "execution_started": None,
                "authorization_consumed": None,
            }
        if (
            result.get("action_id")
            != action_id
            or result.get("plan_id")
            != request.plan_id
            or result.get("transaction_id")
            != public["transaction_id"]
            or result.get("status")
            != "confirmed"
            or result.get("execution_started")
            is not True
            or result.get("authorization_consumed")
            is not True
            or result.get("target_state")
            not in {
                "COMPLETED",
                "ROLLED_BACK",
            }
        ):
            _fail(
                500,
                "recovery_outcome_requires_review",
            )
        return {
            "success": True,
            "status": "confirmed",
            "action_id": action_id,
            "plan_id": request.plan_id,
            "transaction_id":
                public["transaction_id"],
            "execution_started": True,
            "authorization_consumed": True,
            "target_state":
                result["target_state"],
        }
    @router.post(
        "/requests/{action_id}/cancel"
    )
    @_safe_endpoint
    @conversation_lock
    def cancel_recovery(
        action_id: str,
        response: Response,
    ):
        _no_store(response)
        _require_action_id(action_id)
        pending = bridge.get_pending_recovery(
            action_id
        )
        if pending is None:
            _fail(
                404,
                "recovery_request_not_found",
            )
        pending = _require_mapping(pending)
        if pending.get("success") is False:
            _fail(
                404,
                "recovery_request_not_found",
            )
        _public_pending(
            pending,
            expected_id=action_id,
        )
        if (
            bridge.cancel_recovery(
                action_id
            ) is not True
        ):
            _fail(
                409,
                "recovery_cancellation_blocked",
            )
        return {
            "success": True,
            "status": "cancelled",
            "action_id": action_id,
        }
    return router
