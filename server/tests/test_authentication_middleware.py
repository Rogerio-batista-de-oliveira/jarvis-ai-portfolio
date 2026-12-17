"""Security tests for the local ASGI authentication middleware.
No production server, real credentials, databases,
network connections or OpenAI calls are used.
"""
import copy
import json
import unittest
from unittest.mock import patch
from security import local_api_auth as auth
from security import authentication_middleware as middleware
class AuthenticationMiddlewareTests(
    unittest.IsolatedAsyncioTestCase
):
    def setUp(self):
        self.token = "a1" * 32
        self.other = "b2" * 32
        self.authenticator = (
            auth.LocalAPIAuthenticator(
                self.token
            )
        )
        self.calls = []
        self.messages = []
        self.receive_calls = 0
        self.service = (
            middleware.LocalAPIAuthenticationMiddleware(
                self.application,
                self.authenticator,
            )
        )
    def header(
        self,
        token=None,
        name=b"authorization",
        scheme="Bearer",
    ):
        if token is None:
            token = self.token
        return (
            name,
            (
                scheme + " " + token
            ).encode("ascii")
        )
    async def application(
        self,
        scope,
        receive,
        send,
    ):
        self.calls.append(scope)
        if scope["type"] == "lifespan":
            await send({
                "type": "lifespan.startup.complete"
            })
            return
        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [],
        })
        await send({
            "type": "http.response.body",
            "body": b'{"success":true}',
            "more_body": False,
        })
    async def receive(self):
        self.receive_calls += 1
        return {
            "type": "http.request",
            "body": b"",
            "more_body": False,
        }
    async def send(self, message):
        self.messages.append(message)
    def scope(
        self,
        headers=None,
        path="/health",
        method="GET",
        scope_type="http",
    ):
        return {
            "type": scope_type,
            "asgi": {
                "version": "3.0"
            },
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("ascii"),
            "query_string": b"",
            "root_path": "",
            "headers": (
                []
                if headers is None
                else headers
            ),
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8000),
        }
    async def invoke(self, scope):
        self.calls.clear()
        self.messages.clear()
        self.receive_calls = 0
        await self.service(
            scope,
            self.receive,
            self.send,
        )
        return self.messages
    def assert_denied(self):
        self.assertEqual(
            len(self.calls), 0
        )
        self.assertEqual(
            len(self.messages), 2
        )
        self.assertEqual(
            self.messages[0]["type"],
            "http.response.start"
        )
        self.assertEqual(
            self.messages[0]["status"],
            401
        )
        self.assertEqual(
            self.messages[1]["type"],
            "http.response.body"
        )
        self.assertEqual(
            json.loads(
                self.messages[1]["body"]
            ),
            {"detail": "Unauthorized"}
        )
        self.assertFalse(
            self.messages[1]["more_body"]
        )
    def assert_allowed(self):
        self.assertEqual(
            len(self.calls), 1
        )
        self.assertEqual(
            len(self.messages), 2
        )
        self.assertEqual(
            self.messages[0]["status"],
            200
        )
    # ======================================
    # HTTP AUTHENTICATION - 10 TESTS
    # ======================================
    async def test_valid_bearer_accepted(self):
        await self.invoke(
            self.scope([self.header()])
        )
        self.assert_allowed()
    async def test_missing_bearer_denied(self):
        await self.invoke(
            self.scope([])
        )
        self.assert_denied()
    async def test_wrong_bearer_denied(self):
        await self.invoke(
            self.scope([
                self.header(self.other)
            ])
        )
        self.assert_denied()
    async def test_empty_bearer_denied(self):
        await self.invoke(
            self.scope([
                (b"authorization", b"Bearer ")
            ])
        )
        self.assert_denied()
    async def test_invalid_scheme_denied(self):
        for scheme in (
            "Basic",
            "Digest",
            "Token",
            "JWT",
        ):
            with self.subTest(scheme=scheme):
                await self.invoke(
                    self.scope([
                        self.header(
                            scheme=scheme
                        )
                    ])
                )
                self.assert_denied()
    async def test_case_insensitive_scheme(self):
        for scheme in (
            "bearer",
            "BEARER",
            "bEaReR",
        ):
            await self.invoke(
                self.scope([
                    self.header(
                        scheme=scheme
                    )
                ])
            )
            self.assert_allowed()
    async def test_case_insensitive_header_name(self):
        for name in (
            b"Authorization",
            b"AUTHORIZATION",
            b"aUtHoRiZaTiOn",
        ):
            await self.invoke(
                self.scope([
                    self.header(name=name)
                ])
            )
            self.assert_allowed()
    async def test_unrelated_header_not_credential(self):
        await self.invoke(
            self.scope([
                (
                    b"x-api-key",
                    self.token.encode("ascii")
                )
            ])
        )
        self.assert_denied()
    async def test_query_token_not_credential(self):
        scope = self.scope([])
        scope["query_string"] = (
            "token=" + self.token
        ).encode("ascii")
        await self.invoke(scope)
        self.assert_denied()
    async def test_cookie_token_not_credential(self):
        await self.invoke(
            self.scope([
                (
                    b"cookie",
                    (
                        "token=" + self.token
                    ).encode("ascii")
                )
            ])
        )
        self.assert_denied()
    # ======================================
    # HEADER VALIDATION - 10 TESTS
    # ======================================
    async def test_duplicate_identical_headers(self):
        await self.invoke(
            self.scope([
                self.header(),
                self.header(),
            ])
        )
        self.assert_denied()
    async def test_duplicate_conflicting_headers(self):
        for headers in (
            [
                self.header(),
                self.header(self.other),
            ],
            [
                self.header(self.other),
                self.header(),
            ],
        ):
            await self.invoke(
                self.scope(headers)
            )
            self.assert_denied()
    async def test_duplicate_mixed_case_headers(self):
        await self.invoke(
            self.scope([
                self.header(),
                self.header(
                    name=b"Authorization"
                ),
            ])
        )
        self.assert_denied()
    async def test_combined_authorization_values(self):
        value = self.header()[1]
        await self.invoke(
            self.scope([
                (
                    b"authorization",
                    value + b", " + value
                )
            ])
        )
        self.assert_denied()
    async def test_non_ascii_header_denied(self):
        await self.invoke(
            self.scope([
                (
                    b"authorization",
                    b"Bearer " + b"\xff" * 64
                )
            ])
        )
        self.assert_denied()
    async def test_oversized_header_denied(self):
        await self.invoke(
            self.scope([
                (
                    b"authorization",
                    b"Bearer " + b"a" * 10000
                )
            ])
        )
        self.assert_denied()
    async def test_control_characters_denied(self):
        value = self.header()[1]
        for suffix in (
            b"\r",
            b"\n",
            b"\x00",
            b"\t",
            b"\r\nX-Test: injected",
        ):
            await self.invoke(
                self.scope([
                    (
                        b"authorization",
                        value + suffix
                    )
                ])
            )
            self.assert_denied()
    async def test_malformed_header_collection(self):
        for headers in (
            {},
            "invalid",
            b"invalid",
            123,
            iter([self.header()]),
        ):
            await self.invoke(
                self.scope(headers)
            )
            self.assert_denied()
        scope = self.scope()
        del scope["headers"]
        await self.invoke(scope)
        self.assert_denied()
    async def test_malformed_header_entries(self):
        for entry in (
            None,
            (),
            (b"authorization",),
            (b"a", b"b", b"c"),
            ("authorization", b"invalid"),
            (b"authorization", "invalid"),
            (123, b"invalid"),
            (b"authorization", None),
        ):
            await self.invoke(
                self.scope([
                    self.header(),
                    entry,
                ])
            )
            self.assert_denied()
    async def test_tuple_headers_supported(self):
        await self.invoke(
            self.scope((
                self.header(),
                (b"accept", b"application/json"),
            ))
        )
        self.assert_allowed()
    # ======================================
    # ENDPOINT PROTECTION - 6 TESTS
    # ======================================
    async def test_health_requires_authentication(self):
        await self.invoke(
            self.scope(
                path="/health"
            )
        )
        self.assert_denied()
    async def test_chat_requires_authentication(self):
        await self.invoke(
            self.scope(
                path="/chat",
                method="POST",
            )
        )
        self.assert_denied()
    async def test_memory_requires_authentication(self):
        for method in (
            "GET",
            "POST",
            "DELETE",
        ):
            await self.invoke(
                self.scope(
                    path="/memories",
                    method=method,
                )
            )
            self.assert_denied()
    async def test_permission_requires_authentication(self):
        for path in (
            "/permissions/pending",
            "/permissions/example/confirm",
            "/permissions/example/cancel",
        ):
            await self.invoke(
                self.scope(
                    path=path,
                    method="POST",
                )
            )
            self.assert_denied()
    async def test_documentation_requires_authentication(self):
        for path in (
            "/docs",
            "/redoc",
            "/openapi.json",
        ):
            await self.invoke(
                self.scope(path=path)
            )
            self.assert_denied()
    async def test_no_http_method_bypass(self):
        for method in (
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
            "TRACE",
            "CONNECT",
        ):
            await self.invoke(
                self.scope(
                    path="/recovery/confirm",
                    method=method,
                )
            )
            self.assert_denied()
    # ======================================
    # FAILURE HANDLING - 5 TESTS
    # ======================================
    def test_invalid_application_rejected(self):
        for value in (
            None,
            123,
            {},
            "invalid",
        ):
            with self.assertRaises(TypeError):
                middleware.LocalAPIAuthenticationMiddleware(
                    value,
                    self.authenticator,
                )
    def test_invalid_authenticator_rejected(self):
        for value in (
            None,
            self.token,
            {},
            lambda headers: True,
        ):
            with self.assertRaises(TypeError):
                middleware.LocalAPIAuthenticationMiddleware(
                    self.application,
                    value,
                )
    async def test_authentication_exception_fails_closed(self):
        with patch.object(
            auth.LocalAPIAuthenticator,
            "authenticate",
            side_effect=RuntimeError(
                "Synthetic authentication failure"
            ),
        ):
            await self.invoke(
                self.scope([
                    self.header()
                ])
            )
        self.assert_denied()
    async def test_non_boolean_authentication_denied(self):
        for value in (
            None,
            1,
            "true",
            [True],
        ):
            with patch.object(
                auth.LocalAPIAuthenticator,
                "authenticate",
                return_value=value,
            ):
                await self.invoke(
                    self.scope([
                        self.header()
                    ])
                )
            self.assert_denied()
    async def test_header_extraction_failure_fails_closed(self):
        with patch.object(
            middleware,
            "_extract_authorization_headers",
            side_effect=ValueError(
                "Synthetic extraction failure"
            ),
        ):
            await self.invoke(
                self.scope([
                    self.header()
                ])
            )
        self.assert_denied()
    # ======================================
    # CONFIDENTIALITY - 5 TESTS
    # ======================================
    async def test_authorization_not_forwarded(self):
        await self.invoke(
            self.scope([
                self.header(
                    name=b"Authorization"
                )
            ])
        )
        self.assert_allowed()
        forwarded = self.calls[0]["headers"]
        self.assertFalse(
            any(
                name.lower() == b"authorization"
                for name, value in forwarded
            )
        )
    async def test_original_scope_not_modified(self):
        scope = self.scope([
            self.header(),
            (b"accept", b"application/json"),
        ])
        snapshot = copy.deepcopy(scope)
        await self.invoke(scope)
        self.assert_allowed()
        self.assertEqual(
            scope,
            snapshot
        )
        self.assertIsNot(
            self.calls[0],
            scope
        )
        self.assertIsNot(
            self.calls[0]["headers"],
            scope["headers"]
        )
    async def test_other_headers_preserved(self):
        remaining = [
            (b"accept", b"application/json"),
            (b"x-test", b"first"),
            (b"x-test", b"second"),
            (b"content-type", b"application/json"),
        ]
        await self.invoke(
            self.scope([
                self.header(),
                *remaining,
            ])
        )
        self.assert_allowed()
        self.assertEqual(
            self.calls[0]["headers"],
            remaining
        )
    async def test_generic_denial_and_security_headers(self):
        await self.invoke(
            self.scope([
                self.header(self.other)
            ])
        )
        self.assert_denied()
        headers = dict(
            self.messages[0]["headers"]
        )
        body = self.messages[1]["body"]
        self.assertEqual(
            headers[b"content-type"],
            b"application/json"
        )
        self.assertEqual(
            headers[b"www-authenticate"],
            b"Bearer"
        )
        self.assertEqual(
            headers[b"cache-control"],
            b"no-store"
        )
        self.assertEqual(
            headers[b"x-content-type-options"],
            b"nosniff"
        )
        self.assertEqual(
            int(headers[b"content-length"]),
            len(body)
        )
        self.assertNotIn(
            self.token,
            repr(self.messages)
        )
        self.assertNotIn(
            self.other,
            repr(self.messages)
        )
        self.assertEqual(
            self.receive_calls,
            0
        )
    def test_middleware_repr_hides_token(self):
        representation = repr(
            self.service
        )
        self.assertNotIn(
            self.token,
            representation
        )
        self.assertEqual(
            representation,
            "LocalAPIAuthenticationMiddleware("
            "configured=True)"
        )
    # ======================================
    # ASGI AND WEBSOCKET - 4 TESTS
    # ======================================
    async def test_lifespan_forwarded_without_authentication(self):
        scope = {
            "type": "lifespan",
            "asgi": {
                "version": "3.0"
            },
        }
        await self.invoke(scope)
        self.assertEqual(
            len(self.calls), 1
        )
        self.assertIs(
            self.calls[0],
            scope
        )
        self.assertEqual(
            self.messages,
            [{
                "type":
                    "lifespan.startup.complete"
            }]
        )
    async def test_unauthenticated_websocket_denied(self):
        await self.invoke(
            self.scope(
                scope_type="websocket"
            )
        )
        self.assertEqual(
            self.calls, []
        )
        self.assertEqual(
            self.messages,
            [{
                "type": "websocket.close",
                "code": 1008,
            }]
        )
    async def test_authenticated_websocket_denied(self):
        await self.invoke(
            self.scope(
                headers=[self.header()],
                scope_type="websocket",
            )
        )
        self.assertEqual(
            self.calls, []
        )
        self.assertEqual(
            self.messages,
            [{
                "type": "websocket.close",
                "code": 1008,
            }]
        )
    async def test_unknown_asgi_scope_rejected(self):
        for scope_type in (
            None,
            "unknown",
            "tcp",
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "unsupported_asgi_scope",
            ):
                await self.invoke({
                    "type": scope_type
                })
            self.assertEqual(
                self.calls, []
            )
            self.assertEqual(
                self.messages, []
            )
if __name__ == "__main__":
    unittest.main()
