"""Permanent validation error sanitizer tests.
All requests use isolated ASGI applications.
No real network, database or recovery execution.
"""
import asyncio
import json
import unittest
from fastapi import (
    FastAPI,
    HTTPException,
    Header,
    Query,
)
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict
from security.validation_error_sanitizer import (
    install_validation_error_sanitizer,
    sanitized_request_validation_handler,
)
from security.local_api_auth import (
    LocalAPIAuthenticator,
)
from security.authentication_middleware import (
    LocalAPIAuthenticationMiddleware,
)
TOKEN = "a" * 64
WRONG_TOKEN = "b" * 64
SECRET = "SYNTHETIC_PRIVATE_MARKER"
EXPECTED_ERROR = {
    "detail": "invalid_request",
}
class SyntheticRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )
    identifier: str
    count: int
class Unreadable:
    def __getattribute__(self, name):
        raise AssertionError(
            "Sensitive data inspected."
        )
class ValidationErrorSanitizerTests(
    unittest.IsolatedAsyncioTestCase
):
    def setUp(self):
        self.calls = []
        self.app = FastAPI()
        calls = self.calls
        @self.app.post("/synthetic")
        async def body_endpoint(
            request: SyntheticRequest,
        ):
            calls.append("body")
            return {"success": True}
        @self.app.get("/synthetic-query")
        async def query_endpoint(
            limit: int = Query(ge=1, le=100),
        ):
            calls.append("query")
            return {"success": True}
        @self.app.get("/synthetic-path/{identifier}")
        async def path_endpoint(
            identifier: int,
        ):
            calls.append("path")
            return {"success": True}
        @self.app.get("/synthetic-header")
        async def header_endpoint(
            x_count: int = Header(),
        ):
            calls.append("header")
            return {"success": True}
        @self.app.get("/synthetic-conflict")
        async def conflict_endpoint():
            raise HTTPException(
                status_code=409,
                detail="synthetic_conflict",
            )
        @self.app.get("/synthetic-not-found")
        async def not_found_endpoint():
            raise HTTPException(
                status_code=404,
                detail="synthetic_not_found",
            )
        install_validation_error_sanitizer(
            self.app
        )
    async def request(
        self,
        method="POST",
        path="/synthetic",
        body=b"",
        query=b"",
        headers=None,
        authenticated=False,
    ):
        sent = []
        receive_count = 0
        request_headers = [
            (b"host", b"localhost"),
            (b"content-type", b"application/json"),
            (
                b"content-length",
                str(len(body)).encode("ascii"),
            ),
        ]
        if headers:
            request_headers.extend(headers)
        async def receive():
            nonlocal receive_count
            receive_count += 1
            if receive_count > 1:
                return {
                    "type": "http.disconnect",
                }
            return {
                "type": "http.request",
                "body": body,
                "more_body": False,
            }
        async def send(message):
            sent.append(message)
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
            "headers": request_headers,
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
        }
        app = self.app
        if authenticated:
            app = LocalAPIAuthenticationMiddleware(
                app,
                authenticator=LocalAPIAuthenticator(
                    TOKEN
                ),
            )
        await app(
            scope,
            receive,
            send,
        )
        starts = [
            message
            for message in sent
            if message["type"] == "http.response.start"
        ]
        self.assertEqual(len(starts), 1)
        start = starts[0]
        content = b"".join(
            message.get("body", b"")
            for message in sent
            if message["type"] == "http.response.body"
        )
        return {
            "status": start["status"],
            "headers": dict(start["headers"]),
            "body": content,
            "json": json.loads(content),
            "receive_count": receive_count,
        }
    async def rejected(self, **kwargs):
        result = await self.request(
            **kwargs
        )
        self.assertEqual(
            result["status"],
            422,
        )
        self.assertEqual(
            result["json"],
            EXPECTED_ERROR,
        )
        self.assertEqual(
            result["headers"][b"cache-control"],
            b"no-store",
        )
        self.assertEqual(
            result["headers"][b"x-content-type-options"],
            b"nosniff",
        )
        self.assertTrue(
            result["headers"][b"content-type"].startswith(
                b"application/json"
            )
        )
        self.assertNotIn(
            SECRET.encode("ascii"),
            result["body"],
        )
        self.assertEqual(
            self.calls,
            [],
        )
        return result
    # BODY VALIDATION - 16 TESTS
    async def test_01_empty_body(self):
        await self.rejected(body=b"")
    async def test_02_empty_object(self):
        await self.rejected(body=b"{}")
    async def test_03_malformed_json(self):
        await self.rejected(
            body=b"{invalid-json"
        )
    async def test_04_null_body(self):
        await self.rejected(body=b"null")
    async def test_05_array_body(self):
        await self.rejected(body=b"[]")
    async def test_06_scalar_body(self):
        for body in (
            b"123",
            b"true",
            b'"synthetic"',
        ):
            with self.subTest(body=body):
                await self.rejected(
                    body=body
                )
    async def test_07_missing_identifier(self):
        await self.rejected(
            body=b'{"count":1}'
        )
    async def test_08_missing_count(self):
        await self.rejected(
            body=b'{"identifier":"test"}'
        )
    async def test_09_integer_identifier(self):
        await self.rejected(
            body=b'{"identifier":123,"count":1}'
        )
    async def test_10_null_identifier(self):
        await self.rejected(
            body=b'{"identifier":null,"count":1}'
        )
    async def test_11_object_identifier(self):
        await self.rejected(
            body=b'{"identifier":{},"count":1}'
        )
    async def test_12_string_count(self):
        await self.rejected(
            body=b'{"identifier":"test","count":"1"}'
        )
    async def test_13_boolean_count(self):
        await self.rejected(
            body=b'{"identifier":"test","count":true}'
        )
    async def test_14_float_count(self):
        await self.rejected(
            body=b'{"identifier":"test","count":1.5}'
        )
    async def test_15_extra_fields(self):
        await self.rejected(
            body=(
                b'{"identifier":"test","count":1,'
                b'"execution_authorized":true}'
            )
        )
    async def test_16_valid_body_preserved(self):
        result = await self.request(
            body=b'{"identifier":"test","count":1}'
        )
        self.assertEqual(result["status"], 200)
        self.assertEqual(
            result["json"],
            {"success": True},
        )
        self.assertEqual(
            self.calls,
            ["body"],
        )
    # PARAMETER VALIDATION - 8 TESTS
    async def test_17_missing_query(self):
        await self.rejected(
            method="GET",
            path="/synthetic-query",
        )
    async def test_18_invalid_query(self):
        await self.rejected(
            method="GET",
            path="/synthetic-query",
            query=b"limit=SYNTHETIC_PRIVATE_MARKER",
        )
    async def test_19_query_below_minimum(self):
        await self.rejected(
            method="GET",
            path="/synthetic-query",
            query=b"limit=0",
        )
    async def test_20_query_above_maximum(self):
        await self.rejected(
            method="GET",
            path="/synthetic-query",
            query=b"limit=101",
        )
    async def test_21_invalid_path(self):
        await self.rejected(
            method="GET",
            path="/synthetic-path/SYNTHETIC_PRIVATE_MARKER",
        )
    async def test_22_missing_header(self):
        await self.rejected(
            method="GET",
            path="/synthetic-header",
        )
    async def test_23_invalid_header(self):
        await self.rejected(
            method="GET",
            path="/synthetic-header",
            headers=[
                (
                    b"x-count",
                    SECRET.encode("ascii"),
                ),
            ],
        )
    async def test_24_valid_parameters_preserved(self):
        cases = [
            (
                "/synthetic-query",
                b"limit=1",
                [],
            ),
            (
                "/synthetic-query",
                b"limit=100",
                [],
            ),
            (
                "/synthetic-path/123",
                b"",
                [],
            ),
            (
                "/synthetic-header",
                b"",
                [(b"x-count", b"10")],
            ),
        ]
        for path, query, headers in cases:
            result = await self.request(
                method="GET",
                path=path,
                query=query,
                headers=headers,
            )
            self.assertEqual(
                result["status"],
                200,
            )
            self.assertEqual(
                result["json"],
                {"success": True},
            )
        self.assertEqual(
            self.calls,
            ["query", "query", "path", "header"],
        )
    # PRIVACY - 6 TESTS
    async def test_25_sensitive_body_not_reflected(self):
        payload = {
            "identifier": "test",
            "count": SECRET,
        }
        await self.rejected(
            body=json.dumps(payload).encode("utf-8")
        )
    async def test_26_private_field_not_reflected(self):
        payload = {
            "identifier": "test",
            "count": 1,
            "PRIVATE_INTERNAL_FIELD": SECRET,
        }
        result = await self.rejected(
            body=json.dumps(payload).encode("utf-8")
        )
        self.assertNotIn(
            b"PRIVATE_INTERNAL_FIELD",
            result["body"],
        )
    async def test_27_nested_data_not_reflected(self):
        payload = {
            "identifier": "test",
            "count": {
                "source": "C:/synthetic/private.txt",
                "destination": SECRET,
                "plan_id": "f" * 64,
            },
        }
        result = await self.rejected(
            body=json.dumps(payload).encode("utf-8")
        )
        for value in (
            b"private.txt",
            b"source",
            b"destination",
            b"plan_id",
            b"f" * 64,
        ):
            self.assertNotIn(
                value,
                result["body"],
            )
    async def test_28_exception_not_inspected(self):
        response = await (
            sanitized_request_validation_handler(
                None,
                Unreadable(),
            )
        )
        self.assertEqual(
            response.status_code,
            422,
        )
        self.assertEqual(
            json.loads(response.body),
            EXPECTED_ERROR,
        )
    async def test_29_request_not_inspected(self):
        response = await (
            sanitized_request_validation_handler(
                Unreadable(),
                Unreadable(),
            )
        )
        self.assertEqual(
            response.status_code,
            422,
        )
        self.assertEqual(
            json.loads(response.body),
            EXPECTED_ERROR,
        )
    async def test_30_constant_response_under_concurrency(self):
        responses = await asyncio.gather(
            *[
                sanitized_request_validation_handler(
                    Unreadable(),
                    Unreadable(),
                )
                for _ in range(32)
            ]
        )
        self.assertEqual(
            len({id(item) for item in responses}),
            32,
        )
        for response in responses:
            self.assertEqual(
                response.status_code,
                422,
            )
            self.assertEqual(
                json.loads(response.body),
                EXPECTED_ERROR,
            )
            self.assertEqual(
                response.headers["cache-control"],
                "no-store",
            )
            self.assertEqual(
                response.headers["x-content-type-options"],
                "nosniff",
            )
    # INSTALLATION - 5 TESTS
    async def test_31_handler_registered(self):
        self.assertIs(
            self.app.exception_handlers[
                RequestValidationError
            ],
            sanitized_request_validation_handler,
        )
    async def test_32_installation_idempotent(self):
        install_validation_error_sanitizer(
            self.app
        )
        install_validation_error_sanitizer(
            self.app
        )
        self.assertIs(
            self.app.exception_handlers[
                RequestValidationError
            ],
            sanitized_request_validation_handler,
        )
    async def test_33_invalid_application_rejected(self):
        for value in (
            None,
            object(),
            {},
            "FastAPI",
        ):
            with self.subTest(value=type(value)):
                with self.assertRaises(TypeError):
                    install_validation_error_sanitizer(
                        value
                    )
    async def test_34_late_installation_rejected(self):
        await self.rejected(
            body=b"{}"
        )
        self.assertIsNotNone(
            self.app.middleware_stack
        )
        with self.assertRaises(RuntimeError):
            install_validation_error_sanitizer(
                self.app
            )
    async def test_35_unrelated_handlers_preserved(self):
        app = FastAPI()
        original_handlers = dict(
            app.exception_handlers
        )
        install_validation_error_sanitizer(app)
        for key, value in original_handlers.items():
            if key is not RequestValidationError:
                self.assertIs(
                    app.exception_handlers[key],
                    value,
                )
    # COMPATIBILITY AND AUTHENTICATION - 5 TESTS
    async def test_36_http_404_preserved(self):
        result = await self.request(
            method="GET",
            path="/synthetic-not-found",
        )
        self.assertEqual(
            result["status"],
            404,
        )
        self.assertEqual(
            result["json"],
            {"detail": "synthetic_not_found"},
        )
    async def test_37_http_409_preserved(self):
        result = await self.request(
            method="GET",
            path="/synthetic-conflict",
        )
        self.assertEqual(
            result["status"],
            409,
        )
        self.assertEqual(
            result["json"],
            {"detail": "synthetic_conflict"},
        )
    async def test_38_missing_authentication(self):
        result = await self.request(
            authenticated=True,
            body=b"{invalid-json",
        )
        self.assertEqual(
            result["status"],
            401,
        )
        self.assertEqual(
            result["receive_count"],
            0,
        )
        self.assertEqual(
            self.calls,
            [],
        )
    async def test_39_invalid_authentication(self):
        result = await self.request(
            authenticated=True,
            body=b"{}",
            headers=[
                (
                    b"authorization",
                    (
                        "Bearer " + WRONG_TOKEN
                    ).encode("ascii"),
                ),
            ],
        )
        self.assertEqual(
            result["status"],
            401,
        )
        self.assertEqual(
            result["receive_count"],
            0,
        )
        self.assertEqual(
            self.calls,
            [],
        )
    async def test_40_valid_authentication_then_validation(self):
        headers = [
            (
                b"authorization",
                ("Bearer " + TOKEN).encode("ascii"),
            ),
        ]
        await self.rejected(
            authenticated=True,
            headers=headers,
            body=b"{}",
        )
        result = await self.request(
            authenticated=True,
            headers=headers,
            body=b'{"identifier":"test","count":1}',
        )
        self.assertEqual(
            result["status"],
            200,
        )
        self.assertEqual(
            self.calls,
            ["body"],
        )
if __name__ == "__main__":
    unittest.main()
