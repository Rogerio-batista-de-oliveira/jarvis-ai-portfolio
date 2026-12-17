"""Permanent ASGI security tests.
No real network, recovery, database or OpenAI calls.
"""
import asyncio
import json
import unittest
from unittest.mock import patch
from security import recovery_http_security as security
from security.local_api_auth import (
    LocalAPIAuthenticator,
)
from security.authentication_middleware import (
    LocalAPIAuthenticationMiddleware,
)
TOKEN = "a" * 64
WRONG_TOKEN = "b" * 64
PATH = "/recovery/plans"
JSON_HEADERS = [
    (b"content-type", b"application/json"),
]
VALID_BODY = b'{"transaction_id":"synthetic"}'
def chunk(body=b"", more=False):
    return {
        "type": "http.request",
        "body": body,
        "more_body": more,
    }
class RecoveryHTTPSecurityTests(
    unittest.IsolatedAsyncioTestCase
):
    async def simulate(
        self,
        *,
        path=PATH,
        method="POST",
        headers=None,
        body=VALID_BODY,
        chunks=None,
        status=200,
        calls=1,
        authenticate=False,
        receive_override=None,
        scope_type="http",
    ):
        if headers is None:
            headers = list(JSON_HEADERS)
        if chunks is None:
            chunks = [chunk(body)]
        incoming = iter(chunks)
        received = []
        sent = []
        receive_calls = []
        async def receive():
            receive_calls.append(True)
            if receive_override is not None:
                return await receive_override()
            return next(
                incoming,
                {"type": "http.disconnect"},
            )
        async def send(message):
            sent.append(message)
        async def application(
            scope,
            receive,
            send,
        ):
            message = await receive()
            received.append(message)
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"Cache-Control", b"public"),
                    (b"cache-control", b"max-age=3600"),
                    (b"X-Content-Type-Options", b"invalid"),
                    (b"x-synthetic", b"preserved"),
                ],
            })
            await send({
                "type": "http.response.body",
                "body": b'{"success":true}',
                "more_body": False,
            })
        app = security.RecoveryHTTPSecurityMiddleware(
            application
        )
        if authenticate:
            app = LocalAPIAuthenticationMiddleware(
                app,
                authenticator=LocalAPIAuthenticator(
                    TOKEN
                ),
            )
        scope = {
            "type": scope_type,
            "path": path,
            "method": method,
            "headers": headers,
        }
        await app(
            scope,
            receive,
            send,
        )
        self.assertEqual(
            len(sent),
            2,
        )
        self.assertEqual(
            sent[0]["type"],
            "http.response.start",
        )
        self.assertEqual(
            sent[0]["status"],
            status,
            sent,
        )
        self.assertEqual(
            len(received),
            calls,
        )
        self.assertEqual(
            sent[1]["type"],
            "http.response.body",
        )
        response = json.loads(
            sent[1]["body"]
        )
        if (
            scope_type == "http"
            and (
                path == "/recovery"
                or path.startswith("/recovery/")
            )
        ):
            response_headers = [
                (name.lower(), value)
                for name, value in sent[0]["headers"]
            ]
            self.assertEqual(
                [
                    value
                    for name, value in response_headers
                    if name == b"cache-control"
                ],
                [b"no-store"],
            )
            self.assertEqual(
                [
                    value
                    for name, value in response_headers
                    if name == b"x-content-type-options"
                ],
                [b"nosniff"],
            )
        return {
            "received": received,
            "response": response,
            "headers": sent[0]["headers"],
            "receive_calls": len(receive_calls),
        }
    async def rejected(
        self,
        status,
        **kwargs,
    ):
        result = await self.simulate(
            status=status,
            calls=0,
            **kwargs,
        )
        self.assertIn(
            "detail",
            result["response"],
        )
        return result
    # BODY SIZE AND FRAGMENTATION
    async def test_01_valid_json_body(self):
        result = await self.simulate()
        self.assertEqual(
            result["received"][0],
            chunk(VALID_BODY),
        )
    async def test_02_exact_body_limit(self):
        body = (
            b'{"x":"'
            + b"a" * 4088
            + b'"}'
        )
        self.assertEqual(
            len(body),
            4096,
        )
        await self.simulate(body=body)
    async def test_03_body_above_limit(self):
        await self.rejected(
            413,
            body=b"x" * 4097,
        )
    async def test_04_declared_body_above_limit(self):
        result = await self.rejected(
            413,
            headers=JSON_HEADERS + [
                (b"content-length", b"4097"),
            ],
        )
        self.assertEqual(
            result["receive_calls"],
            0,
        )
    async def test_05_fragmented_body_above_limit(self):
        await self.rejected(
            413,
            chunks=[
                chunk(b"x" * 2048, True),
                chunk(b"x" * 2049),
            ],
        )
    async def test_06_fragmented_valid_body(self):
        result = await self.simulate(
            chunks=[
                chunk(b'{"x":', True),
                chunk(b"1}"),
            ],
        )
        self.assertEqual(
            result["received"],
            [chunk(b'{"x":1}')],
        )
    async def test_07_exact_message_limit(self):
        chunks = (
            [chunk(b"", True)] * 127
            + [chunk(b"{}")]
        )
        result = await self.simulate(
            chunks=chunks,
        )
        self.assertEqual(
            result["receive_calls"],
            128,
        )
    async def test_08_message_limit_exceeded(self):
        chunks = (
            [chunk(b"", True)] * 128
            + [chunk(b"{}")]
        )
        result = await self.rejected(
            413,
            chunks=chunks,
        )
        self.assertEqual(
            result["receive_calls"],
            128,
        )
    # HEADER SECURITY
    async def test_09_valid_content_length(self):
        await self.simulate(
            headers=JSON_HEADERS + [
                (
                    b"content-length",
                    str(len(VALID_BODY)).encode("ascii"),
                ),
            ],
        )
    async def test_10_invalid_content_length(self):
        for value in (
            b"-1",
            b"+1",
            b"1.0",
            b"1,2",
            b"",
            b" 2",
            b"9" * 21,
        ):
            with self.subTest(value=value):
                await self.rejected(
                    400,
                    headers=JSON_HEADERS + [
                        (b"content-length", value),
                    ],
                )
    async def test_11_duplicate_content_length(self):
        await self.rejected(
            400,
            headers=JSON_HEADERS + [
                (b"content-length", b"2"),
                (b"Content-Length", b"2"),
            ],
        )
    async def test_12_content_length_mismatch(self):
        for value in (b"1", b"100"):
            with self.subTest(value=value):
                await self.rejected(
                    400,
                    headers=JSON_HEADERS + [
                        (b"content-length", value),
                    ],
                )
    async def test_13_missing_content_type(self):
        await self.rejected(
            415,
            headers=[],
        )
    async def test_14_unsupported_content_type(self):
        for value in (
            b"text/plain",
            b"application/xml",
            b"application/json; charset=latin-1",
        ):
            with self.subTest(value=value):
                await self.rejected(
                    415,
                    headers=[
                        (b"content-type", value),
                    ],
                )
    async def test_15_supported_json_charset(self):
        for value in (
            b"application/json; charset=utf-8",
            b"application/json;charset=utf-8",
            b"Application/JSON",
        ):
            with self.subTest(value=value):
                await self.simulate(
                    headers=[
                        (b"content-type", value),
                    ],
                )
    async def test_16_duplicate_security_headers(self):
        for name, value in (
            (b"content-type", b"application/json"),
            (b"content-encoding", b"identity"),
            (b"transfer-encoding", b"chunked"),
        ):
            with self.subTest(name=name):
                await self.rejected(
                    400,
                    headers=[
                        (name, value),
                        (name.upper(), value),
                    ],
                )
    async def test_17_content_encoding_policy(self):
        await self.rejected(
            415,
            headers=JSON_HEADERS + [
                (b"content-encoding", b"gzip"),
            ],
        )
        await self.simulate(
            headers=JSON_HEADERS + [
                (b"content-encoding", b"identity"),
            ],
        )
    async def test_18_transfer_encoding_policy(self):
        await self.rejected(
            400,
            headers=JSON_HEADERS + [
                (b"content-length", b"2"),
                (b"transfer-encoding", b"chunked"),
            ],
        )
        await self.rejected(
            400,
            headers=JSON_HEADERS + [
                (b"transfer-encoding", b"gzip"),
            ],
        )
        await self.simulate(
            headers=JSON_HEADERS + [
                (b"transfer-encoding", b"chunked"),
            ],
        )
    # STRICT JSON
    async def test_19_duplicate_json_keys(self):
        await self.rejected(
            400,
            body=b'{"x":1,"x":2}',
        )
    async def test_20_nested_duplicate_json_keys(self):
        await self.rejected(
            400,
            body=b'{"x":{"y":1,"y":2}}',
        )
    async def test_21_escaped_duplicate_json_keys(self):
        await self.rejected(
            400,
            body=b'{"x":1,"\\u0078":2}',
        )
    async def test_22_nonfinite_json_constants(self):
        for value in (
            b"NaN",
            b"Infinity",
            b"-Infinity",
        ):
            with self.subTest(value=value):
                await self.rejected(
                    400,
                    body=b'{"x":' + value + b"}",
                )
    async def test_23_float_overflow(self):
        for value in (
            b"1e999",
            b"-1e999",
        ):
            with self.subTest(value=value):
                await self.rejected(
                    400,
                    body=b'{"x":' + value + b"}",
                )
    async def test_24_non_object_json(self):
        for body in (
            b"[]",
            b"null",
            b"true",
            b"123",
            b'"text"',
        ):
            with self.subTest(body=body):
                await self.rejected(
                    400,
                    body=body,
                )
    async def test_25_invalid_utf8_and_malformed_json(self):
        for body in (
            b"\xff",
            b'{"x":}',
            b'{"x":1}{}',
            b'{"x":1,}',
            b'{"x":"\x00"}',
        ):
            with self.subTest(body=body):
                await self.rejected(
                    400,
                    body=body,
                )
    async def test_26_empty_and_deep_json(self):
        for body in (
            b"",
            b" ",
            b'{"x":' + b"[" * 1500
            + b"0" + b"]" * 1500 + b"}",
        ):
            with self.subTest(size=len(body)):
                await self.rejected(
                    400,
                    body=body,
                )
    # METHODS AND ROUTE ISOLATION
    async def test_27_get_without_body(self):
        await self.simulate(
            path="/recovery/diagnostics",
            method="GET",
            headers=[],
            body=b"",
        )
    async def test_28_get_and_head_with_body(self):
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                await self.rejected(
                    400,
                    path="/recovery/diagnostics",
                    method=method,
                    body=b"{}",
                )
    async def test_29_cancel_without_body(self):
        await self.simulate(
            path="/recovery/requests/test/cancel",
            headers=[],
            body=b"",
        )
    async def test_30_cancel_with_body(self):
        await self.rejected(
            400,
            path="/recovery/requests/test/cancel",
            body=b"{}",
        )
    async def test_31_unrelated_routes_unchanged(self):
        for path in (
            "/chat",
            "/memories",
            "/recovery-other",
        ):
            with self.subTest(path=path):
                result = await self.simulate(
                    path=path,
                    headers=[],
                    body=b"x" * 5000,
                )
                self.assertIn(
                    (b"Cache-Control", b"public"),
                    result["headers"],
                )
    async def test_32_recovery_root_protected(self):
        await self.rejected(
            413,
            path="/recovery",
            body=b"x" * 4097,
        )
    # TIMEOUT AND DISCONNECTION
    async def test_33_request_timeout(self):
        async def slow_receive():
            await asyncio.sleep(10)
            return chunk(b"{}")
        with patch.object(
            security,
            "RECOVERY_BODY_TIMEOUT_SECONDS",
            0.02,
        ):
            result = await self.rejected(
                408,
                receive_override=slow_receive,
            )
        self.assertEqual(
            result["response"],
            {"detail": "recovery_request_timeout"},
        )
    async def test_34_client_disconnect(self):
        await self.rejected(
            400,
            chunks=[
                {"type": "http.disconnect"},
            ],
        )
        await self.rejected(
            400,
            chunks=[
                chunk(b'{"x":', True),
                {"type": "http.disconnect"},
            ],
        )
    async def test_35_invalid_asgi_messages(self):
        for message in (
            None,
            {"type": "invalid"},
            {
                "type": "http.request",
                "body": "not bytes",
            },
            {
                "type": "http.request",
                "body": b"{}",
                "more_body": 1,
            },
        ):
            with self.subTest(message=message):
                await self.rejected(
                    400,
                    chunks=[message],
                )
    async def test_36_receive_exception_sanitized(self):
        async def failing_receive():
            raise RuntimeError(
                "SYNTHETIC_PRIVATE_INTERNAL_ERROR"
            )
        result = await self.rejected(
            400,
            receive_override=failing_receive,
        )
        self.assertEqual(
            result["response"],
            {"detail": "invalid_recovery_request"},
        )
    # AUTHENTICATION AND RESPONSE SECURITY
    async def test_37_missing_auth_before_body_read(self):
        result = await self.rejected(
            401,
            authenticate=True,
            body=b"x" * 5000,
        )
        self.assertEqual(
            result["receive_calls"],
            0,
        )
    async def test_38_wrong_and_duplicate_auth(self):
        correct = (
            b"authorization",
            ("Bearer " + TOKEN).encode("ascii"),
        )
        wrong = (
            b"authorization",
            ("Bearer " + WRONG_TOKEN).encode("ascii"),
        )
        for headers in (
            [wrong],
            [correct, correct],
        ):
            result = await self.rejected(
                401,
                authenticate=True,
                headers=JSON_HEADERS + headers,
            )
            self.assertEqual(
                result["receive_calls"],
                0,
            )
    async def test_39_valid_auth_then_http_security(self):
        headers = JSON_HEADERS + [
            (
                b"authorization",
                ("Bearer " + TOKEN).encode("ascii"),
            ),
        ]
        await self.simulate(
            authenticate=True,
            headers=headers,
        )
        await self.rejected(
            413,
            authenticate=True,
            headers=headers,
            body=b"x" * 4097,
        )
        await self.rejected(
            400,
            authenticate=True,
            headers=headers,
            body=b'{"x":1,"x":2}',
        )
    async def test_40_response_headers_hardened(self):
        result = await self.simulate()
        self.assertIn(
            (b"x-synthetic", b"preserved"),
            result["headers"],
        )
        self.assertNotIn(
            (b"Cache-Control", b"public"),
            result["headers"],
        )
        self.assertNotIn(
            (b"cache-control", b"max-age=3600"),
            result["headers"],
        )
        self.assertNotIn(
            (b"X-Content-Type-Options", b"invalid"),
            result["headers"],
        )
if __name__ == "__main__":
    unittest.main()
