"""HTTP contract tests for the isolated recovery router.
All recovery operations use synthetic service mocks.
No real server, network connection or recovery is used.
"""
import asyncio
import json
import unittest
from copy import deepcopy
from functools import wraps
from threading import Lock
from unittest.mock import Mock, patch
from fastapi import FastAPI
from security import recovery_router
from security.local_api_auth import (
    LocalAPIAuthenticator,
)
from security.authentication_middleware import (
    LocalAPIAuthenticationMiddleware,
)
TOKEN = "a" * 64
WRONG_TOKEN = "b" * 64
TRANSACTION_ID = "c" * 32
PLAN_ID = "d" * 64
OTHER_PLAN_ID = "e" * 64
ACTION_ID = "12345678-1234-4234-8234-123456789abc"
OTHER_ACTION_ID = "87654321-4321-4321-8321-cba987654321"
PRIVATE_MARKER = "SYNTHETIC_PRIVATE_INTERNAL_DATA"
BASE = "/recovery"
REQUEST_PATH = BASE + "/requests/" + ACTION_ID
class RecoveryRouterTests(unittest.TestCase):
    def setUp(self):
        self.manager = Mock()
        self.bridge = Mock()
        self.lock = Lock()
        self.lock_entries = 0
        self.loop = asyncio.new_event_loop()
        self.addCleanup(
            self.loop.close
        )
        self.plan = {
            "plan_version": 1,
            "plan_id": PLAN_ID,
            "transaction_id": TRANSACTION_ID,
            "operation": "delete",
            "expected_state": "FILE_MOVED",
            "expected_revision": 1,
            "source": r"F:\Synthetic\source.txt",
            "destination": r"F:\Synthetic\quarantine.txt",
            "decision": "METADATA_PENDING",
            "strategy": "COMMIT_METADATA",
            "reason": "synthetic_recovery",
            "target_state": "COMPLETED",
            "actionable": True,
            "read_only": True,
            "execution_authorized": False,
            "requires_confirmation": True,
            "requires_revalidation": True,
            "identity": {
                "private": PRIVATE_MARKER,
            },
            "preconditions": {
                "private": PRIVATE_MARKER,
            },
            "steps": [
                {"private": PRIVATE_MARKER},
            ],
        }
        self.pending = {
            "success": True,
            "status": "pending_confirmation",
            "action_id": ACTION_ID,
            "plan_id": PLAN_ID,
            "transaction_id": TRANSACTION_ID,
            "description": PRIVATE_MARKER,
            "authorization_id": PRIVATE_MARKER,
            "plan": deepcopy(self.plan),
        }
        self.diagnosis = {
            "success": True,
            "transaction_id": TRANSACTION_ID,
            "operation": "delete",
            "state": "FILE_MOVED",
            "decision": "METADATA_PENDING",
            "reason": "synthetic_recovery",
            "source_status": "MISSING",
            "destination_status": "MATCH",
            "metadata_status": "BEFORE",
            "source": PRIVATE_MARKER,
            "error_type": PRIVATE_MARKER,
        }
        self.report = {
            "success": True,
            "complete": True,
            "recovery_required": True,
            "safe_to_continue": False,
            "terminal_count": 0,
            "pending_count": 1,
            "artifact_count": 0,
            "blocked_count": 0,
            "detail_count": 1,
            "limit": 100,
            "truncated": False,
            "counts": {
                "METADATA_PENDING": 1,
            },
            "transactions": [
                deepcopy(self.diagnosis),
            ],
            "error": PRIVATE_MARKER,
        }
        self.bridge.request_recovery.return_value = (
            deepcopy(self.pending)
        )
        self.bridge.get_pending_recovery.return_value = (
            deepcopy(self.pending)
        )
        self.bridge.cancel_recovery.return_value = True
        self.bridge.confirm_recovery.return_value = {
            "success": True,
            "status": "confirmed",
            "action_id": ACTION_ID,
            "plan_id": PLAN_ID,
            "transaction_id": TRANSACTION_ID,
            "execution_started": True,
            "authorization_consumed": True,
            "target_state": "COMPLETED",
            "authorization_id": PRIVATE_MARKER,
        }
        self.factory = self.start_patch(
            recovery_router,
            "RecoveryPermissionBridge",
            return_value=self.bridge,
        )
        self.generate = self.start_patch(
            recovery_router.recovery_planner,
            "create_recovery_plan",
            return_value={
                "success": True,
                "plan": deepcopy(self.plan),
            },
        )
        self.verify = self.start_patch(
            recovery_router.recovery_planner,
            "verify_plan_integrity",
            return_value=True,
        )
        self.diagnose = self.start_patch(
            recovery_router.transaction_recovery,
            "diagnose_transaction",
            return_value=deepcopy(
                self.diagnosis
            ),
        )
        self.diagnose_all = self.start_patch(
            recovery_router.transaction_recovery,
            "diagnose_pending_transactions",
            return_value=deepcopy(
                self.report
            ),
        )
        self.app = FastAPI()
        self.app.add_middleware(
            LocalAPIAuthenticationMiddleware,
            authenticator=LocalAPIAuthenticator(
                TOKEN
            ),
        )
        self.router = (
            recovery_router.create_recovery_router(
                self.manager,
                self.shared_lock,
            )
        )
        self.app.include_router(
            self.router
        )
        self.factory.assert_called_once_with(
            self.manager
        )
        self.assertFalse(
            self.bridge.mock_calls
        )
    def start_patch(self, obj, name, **kwargs):
        patcher = patch.object(
            obj,
            name,
            **kwargs,
        )
        result = patcher.start()
        self.addCleanup(
            patcher.stop
        )
        return result
    def shared_lock(self, function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            with self.lock:
                self.lock_entries += 1
                return function(
                    *args,
                    **kwargs,
                )
        return wrapped
    def request(
        self,
        method,
        path,
        payload=None,
        headers=None,
        query=b"",
    ):
        if headers is None:
            headers = [
                (
                    b"authorization",
                    (
                        "Bearer " + TOKEN
                    ).encode("ascii"),
                ),
            ]
        headers = list(headers)
        body = b""
        if payload is not None:
            body = json.dumps(
                payload
            ).encode("utf-8")
            headers.append(
                (
                    b"content-type",
                    b"application/json",
                )
            )
        messages = []
        sent = False
        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }
            return {
                "type": "http.disconnect",
            }
        async def send(message):
            messages.append(message)
        scope = {
            "type": "http",
            "asgi": {
                "version": "3.0",
                "spec_version": "2.4",
            },
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "root_path": "",
            "query_string": query,
            "headers": headers,
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8000),
        }
        self.loop.run_until_complete(
            self.app(
                scope,
                receive,
                send,
            )
        )
        start = next(
            item
            for item in messages
            if item["type"]
            == "http.response.start"
        )
        content = b"".join(
            item.get("body", b"")
            for item in messages
            if item["type"]
            == "http.response.body"
        )
        return (
            start["status"],
            dict(start["headers"]),
            json.loads(
                content.decode("utf-8")
            ),
        )
    def check(
        self,
        method,
        path,
        expected,
        payload=None,
        **kwargs,
    ):
        status, headers, body = self.request(
            method,
            path,
            payload,
            **kwargs,
        )
        self.assertEqual(
            status,
            expected,
            body,
        )
        return headers, body
    def assert_private(self, body):
        self.assertNotIn(
            PRIVATE_MARKER,
            json.dumps(body),
        )
    def assert_no_recovery_calls(self):
        self.bridge.request_recovery.assert_not_called()
        self.bridge.confirm_recovery.assert_not_called()
        self.bridge.cancel_recovery.assert_not_called()
    def plan_payload(self):
        return {
            "transaction_id": TRANSACTION_ID,
        }
    def request_payload(self):
        return {
            "transaction_id": TRANSACTION_ID,
            "plan_id": PLAN_ID,
        }
    def confirm_payload(self):
        return {
            "plan_id": PLAN_ID,
        }
    # -------------------------------------------------
    # ROUTE REGISTRATION AND AUTHENTICATION
    # -------------------------------------------------
    def test_01_exact_route_count(self):
        self.assertEqual(
            len(self.router.routes),
            7,
        )
        self.assertEqual(
            len(self.app.openapi()["paths"]),
            7,
        )
    def test_02_missing_authentication(self):
        self.check(
            "GET",
            BASE + "/diagnostics",
            401,
            headers=[],
        )
        self.diagnose_all.assert_not_called()
        self.assertEqual(
            self.lock_entries,
            0,
        )
    def test_03_wrong_token(self):
        self.check(
            "GET",
            BASE + "/diagnostics",
            401,
            headers=[
                (
                    b"authorization",
                    (
                        "Bearer " + WRONG_TOKEN
                    ).encode("ascii"),
                ),
            ],
        )
        self.diagnose_all.assert_not_called()
    def test_04_duplicate_authorization(self):
        header = (
            b"authorization",
            (
                "Bearer " + TOKEN
            ).encode("ascii"),
        )
        self.check(
            "GET",
            BASE + "/diagnostics",
            401,
            headers=[header, header],
        )
        self.diagnose_all.assert_not_called()
    def test_05_transaction_requires_auth(self):
        self.check(
            "GET",
            BASE + "/transactions/" + TRANSACTION_ID,
            401,
            headers=[],
        )
        self.diagnose.assert_not_called()
    def test_06_plan_requires_auth(self):
        self.check(
            "POST",
            BASE + "/plans",
            401,
            self.plan_payload(),
            headers=[],
        )
        self.generate.assert_not_called()
    def test_07_request_requires_auth(self):
        self.check(
            "POST",
            BASE + "/requests",
            401,
            self.request_payload(),
            headers=[],
        )
        self.assert_no_recovery_calls()
    def test_08_lookup_requires_auth(self):
        self.check(
            "GET",
            REQUEST_PATH,
            401,
            headers=[],
        )
        self.bridge.get_pending_recovery.assert_not_called()
    def test_09_confirmation_requires_auth(self):
        self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            401,
            self.confirm_payload(),
            headers=[],
        )
        self.assert_no_recovery_calls()
    def test_10_cancellation_requires_auth(self):
        self.check(
            "POST",
            REQUEST_PATH + "/cancel",
            401,
            headers=[],
        )
        self.assert_no_recovery_calls()
    # -------------------------------------------------
    # DIAGNOSTIC CONTRACT
    # -------------------------------------------------
    def test_11_diagnostic_report(self):
        headers, body = self.check(
            "GET",
            BASE + "/diagnostics",
            200,
        )
        self.assertTrue(
            body["read_only"]
        )
        self.assertFalse(
            body["execution_authorized"]
        )
        self.assertEqual(
            body["pending_count"],
            1,
        )
        self.assertEqual(
            headers[b"cache-control"],
            b"no-store",
        )
        self.assertEqual(
            self.lock_entries,
            1,
        )
        self.diagnose_all.assert_called_once_with(
            limit=100
        )
        self.assert_private(body)
        self.assert_no_recovery_calls()
    def test_12_custom_report_limit(self):
        self.check(
            "GET",
            BASE + "/diagnostics",
            200,
            query=b"limit=25",
        )
        self.diagnose_all.assert_called_once_with(
            limit=25
        )
    def test_13_report_limit_outside_bounds(self):
        for value in (0, -1, 1001):
            with self.subTest(value=value):
                self.check(
                    "GET",
                    BASE + "/diagnostics",
                    422,
                    query=(
                        "limit=" + str(value)
                    ).encode("ascii"),
                )
        self.diagnose_all.assert_not_called()
    def test_14_transaction_diagnostic(self):
        _, body = self.check(
            "GET",
            BASE + "/transactions/" + TRANSACTION_ID,
            200,
        )
        self.assertEqual(
            body["transaction_id"],
            TRANSACTION_ID,
        )
        self.assert_private(body)
        self.diagnose.assert_called_once_with(
            TRANSACTION_ID
        )
        self.assert_no_recovery_calls()
    def test_15_invalid_transaction_identifier(self):
        self.check(
            "GET",
            BASE + "/transactions/invalid",
            400,
        )
        self.diagnose.assert_not_called()
    def test_16_diagnostic_exception_is_sanitized(self):
        self.diagnose_all.side_effect = (
            RuntimeError(PRIVATE_MARKER)
        )
        _, body = self.check(
            "GET",
            BASE + "/diagnostics",
            500,
        )
        self.assert_private(body)
        self.assertEqual(
            body["detail"],
            "recovery_operation_failed",
        )
    # -------------------------------------------------
    # RECOVERY PLAN CONTRACT
    # -------------------------------------------------
    def test_17_plan_generated_by_server(self):
        _, body = self.check(
            "POST",
            BASE + "/plans",
            200,
            self.plan_payload(),
        )
        self.assertEqual(
            body["plan"]["plan_id"],
            PLAN_ID,
        )
        self.assertFalse(
            body["execution_authorized"]
        )
        self.generate.assert_called_once_with(
            TRANSACTION_ID
        )
        self.assert_private(body)
        self.assert_no_recovery_calls()
    def test_18_plan_missing_identifier(self):
        self.check(
            "POST",
            BASE + "/plans",
            422,
            {},
        )
        self.generate.assert_not_called()
    def test_19_plan_rejects_extra_fields(self):
        self.check(
            "POST",
            BASE + "/plans",
            422,
            {
                "transaction_id": TRANSACTION_ID,
                "execution_authorized": True,
            },
        )
        self.generate.assert_not_called()
    def test_20_plan_rejects_uppercase_identifier(self):
        self.check(
            "POST",
            BASE + "/plans",
            422,
            {
                "transaction_id": "A" * 32,
            },
        )
        self.generate.assert_not_called()
    def test_21_plan_rejects_integer_identifier(self):
        self.check(
            "POST",
            BASE + "/plans",
            422,
            {
                "transaction_id": 123,
            },
        )
        self.generate.assert_not_called()
    def test_22_unavailable_plan(self):
        self.generate.return_value = {
            "success": False,
            "error": PRIVATE_MARKER,
        }
        _, body = self.check(
            "POST",
            BASE + "/plans",
            409,
            self.plan_payload(),
        )
        self.assert_private(body)
        self.assert_no_recovery_calls()
    def test_23_invalid_plan_integrity(self):
        self.verify.return_value = False
        self.check(
            "POST",
            BASE + "/plans",
            500,
            self.plan_payload(),
        )
        self.assert_no_recovery_calls()
    def test_24_plan_transaction_binding(self):
        wrong = deepcopy(self.plan)
        wrong["transaction_id"] = "f" * 32
        self.generate.return_value = {
            "success": True,
            "plan": wrong,
        }
        self.check(
            "POST",
            BASE + "/plans",
            500,
            self.plan_payload(),
        )
        self.assert_no_recovery_calls()
    # -------------------------------------------------
    # RECOVERY REQUEST CONTRACT
    # -------------------------------------------------
    def test_25_request_uses_server_plan(self):
        _, body = self.check(
            "POST",
            BASE + "/requests",
            201,
            self.request_payload(),
        )
        self.bridge.request_recovery.assert_called_once_with(
            self.plan
        )
        self.assertEqual(
            body["action_id"],
            ACTION_ID,
        )
        self.assertFalse(
            body["execution_started"]
        )
        self.assert_private(body)
        self.bridge.confirm_recovery.assert_not_called()
    def test_26_stale_plan_identifier(self):
        payload = self.request_payload()
        payload["plan_id"] = OTHER_PLAN_ID
        self.check(
            "POST",
            BASE + "/requests",
            409,
            payload,
        )
        self.assert_no_recovery_calls()
    def test_27_non_actionable_plan(self):
        plan = deepcopy(self.plan)
        plan["actionable"] = False
        self.generate.return_value = {
            "success": True,
            "plan": plan,
        }
        self.check(
            "POST",
            BASE + "/requests",
            409,
            self.request_payload(),
        )
        self.assert_no_recovery_calls()
    def test_28_request_rejects_client_plan(self):
        payload = self.request_payload()
        payload["plan"] = self.plan
        self.check(
            "POST",
            BASE + "/requests",
            422,
            payload,
        )
        self.generate.assert_not_called()
        self.assert_no_recovery_calls()
    def test_29_request_bridge_failure(self):
        self.bridge.request_recovery.return_value = {
            "success": False,
            "reason": PRIVATE_MARKER,
        }
        _, body = self.check(
            "POST",
            BASE + "/requests",
            409,
            self.request_payload(),
        )
        self.assert_private(body)
        self.bridge.confirm_recovery.assert_not_called()
    def test_30_request_binding_mismatch(self):
        self.bridge.request_recovery.return_value[
            "plan_id"
        ] = OTHER_PLAN_ID
        self.check(
            "POST",
            BASE + "/requests",
            500,
            self.request_payload(),
        )
        self.bridge.confirm_recovery.assert_not_called()
    # -------------------------------------------------
    # LOOKUP, CONFIRMATION AND CANCELLATION
    # -------------------------------------------------
    def test_31_pending_request_lookup(self):
        _, body = self.check(
            "GET",
            REQUEST_PATH,
            200,
        )
        self.assertEqual(
            body["status"],
            "pending_confirmation",
        )
        self.assertEqual(
            body["action_id"],
            ACTION_ID,
        )
        self.assert_private(body)
        self.assert_no_recovery_calls()
    def test_32_invalid_action_identifier(self):
        self.check(
            "GET",
            BASE + "/requests/invalid",
            400,
        )
        self.bridge.get_pending_recovery.assert_not_called()
    def test_33_missing_pending_request(self):
        self.bridge.get_pending_recovery.return_value = None
        self.check(
            "GET",
            REQUEST_PATH,
            404,
        )
        self.assert_no_recovery_calls()
    def test_34_pending_action_binding_mismatch(self):
        self.bridge.get_pending_recovery.return_value[
            "action_id"
        ] = OTHER_ACTION_ID
        self.check(
            "GET",
            REQUEST_PATH,
            500,
        )
        self.assert_no_recovery_calls()
    def test_35_confirmation_exact_plan_binding(self):
        _, body = self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            200,
            self.confirm_payload(),
        )
        self.bridge.confirm_recovery.assert_called_once_with(
            ACTION_ID,
            PLAN_ID,
        )
        self.assertTrue(
            body["authorization_consumed"]
        )
        self.assertTrue(
            body["execution_started"]
        )
        self.assertEqual(
            body["target_state"],
            "COMPLETED",
        )
        self.assert_private(body)
    def test_36_confirmation_wrong_plan(self):
        self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            409,
            {
                "plan_id": OTHER_PLAN_ID,
            },
        )
        self.bridge.confirm_recovery.assert_not_called()
    def test_37_confirmation_failure_requires_review(self):
        self.bridge.confirm_recovery.return_value = {
            "success": False,
            "reason": PRIVATE_MARKER,
        }
        _, body = self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            409,
            self.confirm_payload(),
        )
        self.assertTrue(
            body["manual_review_required"]
        )
        self.assertIsNone(
            body["execution_started"]
        )
        self.assertIsNone(
            body["authorization_consumed"]
        )
        self.assert_private(body)
    def test_38_duplicate_confirmation_blocked(self):
        self.bridge.get_pending_recovery.side_effect = [
            deepcopy(self.pending),
            None,
        ]
        self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            200,
            self.confirm_payload(),
        )
        self.check(
            "POST",
            REQUEST_PATH + "/confirm",
            404,
            self.confirm_payload(),
        )
        self.bridge.confirm_recovery.assert_called_once_with(
            ACTION_ID,
            PLAN_ID,
        )
    def test_39_cancel_pending_request(self):
        _, body = self.check(
            "POST",
            REQUEST_PATH + "/cancel",
            200,
        )
        self.assertEqual(
            body["status"],
            "cancelled",
        )
        self.bridge.cancel_recovery.assert_called_once_with(
            ACTION_ID
        )
        self.bridge.confirm_recovery.assert_not_called()
    def test_40_cancel_missing_request(self):
        self.bridge.get_pending_recovery.return_value = None
        self.check(
            "POST",
            REQUEST_PATH + "/cancel",
            404,
        )
        self.assert_no_recovery_calls()
if __name__ == "__main__":
    unittest.main()
