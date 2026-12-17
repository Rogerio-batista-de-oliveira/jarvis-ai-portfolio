import asyncio
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4
import openai
from memory.memory_store import MemoryStore
from memory.conversation_store import ConversationStore
from permissions.permission_manager import PermissionManager
from tools.memory_tools import MemoryTools
from security.local_api_auth import (
    AuthenticationConfigurationError,
)
SERVER_FILE = (
    Path(__file__).resolve().parents[1]
    / "server.py"
)
TOKEN = "a" * 64
WRONG_TOKEN = "b" * 64
TOKEN_VARIABLE = "JARVIS_LOCAL_API_TOKEN"
class FastAPIAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(
            self.stack.enter_context(
                tempfile.TemporaryDirectory(
                    prefix="jarvis-fastapi-test-"
                )
            )
        )
        self.server_file = (
            self.directory / "server.py"
        )
        shutil.copyfile(
            SERVER_FILE,
            self.server_file,
        )
        self.environment = {
            TOKEN_VARIABLE: TOKEN,
            "OPENAI_API_KEY":
                "synthetic-test-key-not-real",
        }
        self.openai_client = Mock()
        self.memory_store = Mock()
        self.conversation_store = Mock()
        self.conversation_store.get_conversation_id.return_value = (
            "synthetic-conversation"
        )
        self.permission_manager = Mock()
        self.memory_tools = Mock()
        self.openai_factory = self.stack.enter_context(
            patch.object(
                openai,
                "OpenAI",
                return_value=self.openai_client,
            )
        )
        self.memory_factory = self.stack.enter_context(
            patch(
                "memory.memory_store.MemoryStore",
                return_value=self.memory_store,
            )
        )
        self.conversation_factory = self.stack.enter_context(
            patch(
                "memory.conversation_store.ConversationStore",
                return_value=self.conversation_store,
            )
        )
        self.permission_factory = self.stack.enter_context(
            patch(
                "permissions.permission_manager.PermissionManager",
                return_value=self.permission_manager,
            )
        )
        self.tools_factory = self.stack.enter_context(
            patch(
                "tools.memory_tools.MemoryTools",
                return_value=self.memory_tools,
            )
        )
        # Initialize the event loop before blocking network
        # connections. Windows asyncio may require a local
        # socket pair during event loop initialization.
        self.event_loop = asyncio.new_event_loop()
        self.stack.callback(
            self.event_loop.close
        )
        self.stack.enter_context(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError(
                    "Network connection forbidden"
                ),
            )
        )
        self.stack.enter_context(
            patch(
                "socket.create_connection",
                side_effect=AssertionError(
                    "Network connection forbidden"
                ),
            )
        )
        self.module = self.load_server(
            self.environment
        )
        self.app = self.module.app
        self.openai_client.reset_mock()
        self.memory_store.reset_mock()
        self.conversation_store.reset_mock()
        self.permission_manager.reset_mock()
        self.memory_tools.reset_mock()
    def load_server(self, environment):
        name = (
            "_jarvis_auth_test_"
            + uuid4().hex
        )
        spec = importlib.util.spec_from_file_location(
            name,
            self.server_file,
        )
        module = importlib.util.module_from_spec(
            spec
        )
        sys.modules[name] = module
        try:
            with patch.dict(
                os.environ,
                environment,
                clear=True,
            ):
                spec.loader.exec_module(module)
            return module
        finally:
            sys.modules.pop(name, None)
    def valid_headers(self):
        return [
            (
                b"authorization",
                ("Bearer " + TOKEN).encode("ascii"),
            )
        ]
    def request(
        self,
        method,
        path,
        headers=None,
        body=b"",
        query=b"",
    ):
        if headers is None:
            headers = []
        messages = []
        request_sent = False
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
            "query_string": query,
            "root_path": "",
            "headers": [
                (b"host", b"127.0.0.1:8000"),
                *headers,
            ],
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8000),
            "state": {},
        }
        async def receive():
            nonlocal request_sent
            if not request_sent:
                request_sent = True
                return {
                    "type": "http.request",
                    "body": body,
                    "more_body": False,
                }
            return {
                "type": "http.disconnect"
            }
        async def send(message):
            messages.append(message)
        async def invoke():
            await self.app(
                scope,
                receive,
                send,
            )
        self.event_loop.run_until_complete(
            invoke()
        )
        starts = [
            item
            for item in messages
            if item["type"]
                == "http.response.start"
        ]
        self.assertEqual(len(starts), 1)
        response_body = b"".join(
            item.get("body", b"")
            for item in messages
            if item["type"]
                == "http.response.body"
        )
        return (
            starts[0]["status"],
            starts[0]["headers"],
            response_body,
        )
    def assert_services_untouched(self):
        for service in (
            self.openai_client,
            self.memory_store,
            self.conversation_store,
            self.permission_manager,
            self.memory_tools,
        ):
            self.assertEqual(
                service.mock_calls,
                [],
            )
    def assert_denied(
        self,
        method,
        path,
        headers=None,
        body=b"",
        query=b"",
    ):
        status, response_headers, content = (
            self.request(
                method,
                path,
                headers=headers,
                body=body,
                query=query,
            )
        )
        self.assertEqual(status, 401)
        self.assertNotIn(
            TOKEN.encode("ascii"),
            content,
        )
        self.assertNotIn(
            WRONG_TOKEN.encode("ascii"),
            content,
        )
        self.assert_services_untouched()
    def test_health_requires_authentication(self):
        self.assert_denied("GET", "/health")
    def test_memories_read_requires_authentication(self):
        self.assert_denied("GET", "/memories")
    def test_memories_write_requires_authentication(self):
        self.assert_denied("POST", "/memories")
    def test_pending_requires_authentication(self):
        self.assert_denied(
            "GET",
            "/permissions/pending",
        )
    def test_interrupted_requires_authentication(self):
        self.assert_denied(
            "GET",
            "/permissions/interrupted",
        )
    def test_confirm_requires_authentication(self):
        self.assert_denied(
            "POST",
            "/permissions/synthetic/confirm",
        )
    def test_cancel_requires_authentication(self):
        self.assert_denied(
            "POST",
            "/permissions/synthetic/cancel",
        )
    def test_discard_requires_authentication(self):
        self.assert_denied(
            "POST",
            "/permissions/synthetic/discard-interrupted",
        )
    def test_chat_requires_authentication(self):
        self.assert_denied(
            "POST",
            "/chat",
        )
    def test_reset_requires_authentication(self):
        self.assert_denied(
            "POST",
            "/conversation/reset",
        )
    def test_docs_requires_authentication(self):
        self.assert_denied("GET", "/docs")
    def test_redoc_requires_authentication(self):
        self.assert_denied("GET", "/redoc")
    def test_openapi_requires_authentication(self):
        self.assert_denied("GET", "/openapi.json")
    def test_oauth_redirect_requires_authentication(self):
        self.assert_denied(
            "GET",
            "/docs/oauth2-redirect",
        )
    def test_unknown_route_requires_authentication(self):
        self.assert_denied(
            "GET",
            "/unknown-synthetic-route",
        )
    def test_wrong_token(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=[
                (
                    b"authorization",
                    (
                        "Bearer " + WRONG_TOKEN
                    ).encode("ascii"),
                )
            ],
        )
    def test_empty_authorization(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=[
                (b"authorization", b"")
            ],
        )
    def test_basic_authentication_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=[
                (
                    b"authorization",
                    b"Basic c3ludGhldGlj",
                )
            ],
        )
    def test_duplicate_valid_headers_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=(
                self.valid_headers()
                + self.valid_headers()
            ),
        )
    def test_conflicting_headers_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=(
                self.valid_headers()
                + [
                    (
                        b"authorization",
                        (
                            "Bearer " + WRONG_TOKEN
                        ).encode("ascii"),
                    )
                ]
            ),
        )
    def test_query_token_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            query=(
                "token=" + TOKEN
            ).encode("ascii"),
        )
    def test_cookie_token_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=[
                (
                    b"cookie",
                    (
                        "token=" + TOKEN
                    ).encode("ascii"),
                )
            ],
        )
    def test_custom_token_header_rejected(self):
        self.assert_denied(
            "GET",
            "/health",
            headers=[
                (
                    b"x-api-key",
                    TOKEN.encode("ascii"),
                )
            ],
        )
    def test_invalid_json_blocked_before_validation(self):
        self.assert_denied(
            "POST",
            "/chat",
            headers=[
                (
                    b"content-type",
                    b"application/json",
                )
            ],
            body=b"{invalid-json",
        )
    def test_unauthenticated_options_rejected(self):
        self.assert_denied(
            "OPTIONS",
            "/health",
        )
    def test_unauthenticated_head_rejected(self):
        self.assert_denied(
            "HEAD",
            "/health",
        )
    def test_valid_token_reaches_openapi(self):
        status, headers, content = self.request(
            "GET",
            "/openapi.json",
            headers=self.valid_headers(),
        )
        self.assertEqual(status, 200)
        self.assertIn(b'"openapi"', content)
        self.assertNotIn(
            TOKEN.encode("ascii"),
            content,
        )
        self.assert_services_untouched()
    def test_valid_token_reaches_docs(self):
        status, headers, content = self.request(
            "GET",
            "/docs",
            headers=self.valid_headers(),
        )
        self.assertEqual(status, 200)
        self.assert_services_untouched()
    def test_valid_token_reaches_redoc(self):
        status, headers, content = self.request(
            "GET",
            "/redoc",
            headers=self.valid_headers(),
        )
        self.assertEqual(status, 200)
        self.assert_services_untouched()
    def test_valid_token_reaches_router_404(self):
        status, headers, content = self.request(
            "GET",
            "/unknown-synthetic-route",
            headers=self.valid_headers(),
        )
        self.assertEqual(status, 404)
        self.assert_services_untouched()
    def test_valid_token_reaches_router_405(self):
        status, headers, content = self.request(
            "PUT",
            "/health",
            headers=self.valid_headers(),
        )
        self.assertEqual(status, 405)
        self.assert_services_untouched()
    def test_valid_token_reaches_body_validation(self):
        status, headers, content = self.request(
            "POST",
            "/chat",
            headers=(
                self.valid_headers()
                + [
                    (
                        b"content-type",
                        b"application/json",
                    )
                ]
            ),
            body=b"{invalid-json",
        )
        self.assertEqual(status, 422)
        self.assert_services_untouched()
    def test_valid_lowercase_bearer_scheme(self):
        status, headers, content = self.request(
            "GET",
            "/openapi.json",
            headers=[
                (
                    b"authorization",
                    (
                        "bearer " + TOKEN
                    ).encode("ascii"),
                )
            ],
        )
        self.assertEqual(status, 200)
    def test_startup_without_token_fails_closed(self):
        environment = dict(
            self.environment
        )
        environment.pop(TOKEN_VARIABLE)
        self.assert_startup_denied(
            environment
        )
    def test_startup_with_invalid_token_fails_closed(self):
        environment = dict(
            self.environment
        )
        environment[TOKEN_VARIABLE] = (
            "invalid-token"
        )
        self.assert_startup_denied(
            environment
        )
    def test_startup_with_empty_token_fails_closed(self):
        environment = dict(
            self.environment
        )
        environment[TOKEN_VARIABLE] = ""
        self.assert_startup_denied(
            environment
        )
    def assert_startup_denied(self, environment):
        factories = (
            self.openai_factory,
            self.memory_factory,
            self.conversation_factory,
            self.permission_factory,
            self.tools_factory,
        )
        before = [
            factory.call_count
            for factory in factories
        ]
        with self.assertRaises(
            AuthenticationConfigurationError
        ):
            self.load_server(environment)
        after = [
            factory.call_count
            for factory in factories
        ]
        self.assertEqual(before, after)
    def test_valid_startup_initializes_services(self):
        self.assertEqual(
            self.openai_factory.call_count,
            1,
        )
        self.assertEqual(
            self.memory_factory.call_count,
            1,
        )
        self.assertEqual(
            self.conversation_factory.call_count,
            1,
        )
        self.assertEqual(
            self.permission_factory.call_count,
            1,
        )
        self.assertEqual(
            self.tools_factory.call_count,
            1,
        )
    def test_environment_change_does_not_replace_token(self):
        with patch.dict(
            os.environ,
            {
                TOKEN_VARIABLE: WRONG_TOKEN
            },
            clear=True,
        ):
            status, headers, content = self.request(
                "GET",
                "/openapi.json",
                headers=self.valid_headers(),
            )
            self.assertEqual(status, 200)
            self.assert_denied(
                "GET",
                "/health",
                headers=[
                    (
                        b"authorization",
                        (
                            "Bearer " + WRONG_TOKEN
                        ).encode("ascii"),
                    )
                ],
            )
    def test_single_authentication_middleware(self):
        names = [
            item.cls.__name__
            for item in self.app.user_middleware
        ]
        self.assertEqual(
            names.count(
                "LocalAPIAuthenticationMiddleware"
            ),
            1,
        )
    def test_repeated_denials_do_not_unlock_application(self):
        for _ in range(5):
            self.assert_denied(
                "POST",
                "/chat",
            )
        self.assert_denied(
            "GET",
            "/memories",
        )
if __name__ == "__main__":
    unittest.main()
