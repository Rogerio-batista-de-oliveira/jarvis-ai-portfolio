"""HTTP security tests for generic permission routes."""
import importlib.util
import json
import shutil
import sqlite3
import sys
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4
import test_fastapi_authentication as auth_fixture
SERVER_ROOT = Path(__file__).resolve().parent.parent
MANAGER_SOURCE = (
    SERVER_ROOT / "permissions/permission_manager.py"
)
RECOVERY = "execute_recovery_plan"
NORMAL = "create_file"
SECRET_MARKER = "SYNTHETIC_RECOVERY_PRIVATE_DATA"
UNKNOWN = "00000000-0000-4000-8000-000000000000"
PENDING = "/permissions/pending"
INTERRUPTED = "/permissions/interrupted"
_fixture = getattr(
    auth_fixture,
    "FastAPIAuthenticationTests",
)
class GenericPermissionRouteTests(unittest.TestCase):
    _fixture_setup = _fixture.setUp
    load_server = _fixture.load_server
    valid_headers = _fixture.valid_headers
    request = _fixture.request
    def setUp(self):
        self._fixture_setup()
        isolated_server = self.directory / "isolated_server"
        manager_directory = (
            isolated_server / "permissions"
        )
        manager_directory.mkdir(parents=True)
        manager_file = (
            manager_directory / "permission_manager.py"
        )
        shutil.copyfile(
            MANAGER_SOURCE,
            manager_file,
        )
        name = (
            "_jarvis_generic_permissions_"
            + uuid4().hex
        )
        spec = importlib.util.spec_from_file_location(
            name,
            manager_file,
        )
        manager_module = (
            importlib.util.module_from_spec(spec)
        )
        sys.modules[name] = manager_module
        self.addCleanup(
            sys.modules.pop,
            name,
            None,
        )
        spec.loader.exec_module(manager_module)
        self.manager = (
            manager_module.PermissionManager()
        )
        self.database = Path(
            self.manager.database_path
        ).resolve()
        self.assertEqual(
            self.database.parent,
            isolated_server.resolve() / "data",
        )
        self.assertTrue(
            self.database.is_relative_to(
                self.directory.resolve()
            )
        )
        self.assertNotEqual(
            self.database,
            SERVER_ROOT / "data/jarvis_memory.db",
        )
        self.module.permission_manager = self.manager
        self.execute = Mock(
            return_value={
                "success": True,
                "message": "Synthetic execution",
            }
        )
        self.sync = Mock(return_value=True)
        self.stack.enter_context(
            patch.object(
                self.module,
                "execute_tool",
                self.execute,
            )
        )
        self.stack.enter_context(
            patch.object(
                self.module,
                "sync_authorization_result",
                self.sync,
            )
        )
    def create(self, tool=RECOVERY):
        action = self.manager.create_pending_action(
            tool_name=tool,
            arguments={
                "synthetic": True,
                "value": SECRET_MARKER
                if tool == RECOVERY
                else "normal-test-data",
            },
            description=(
                SECRET_MARKER
                if tool == RECOVERY
                else "Synthetic normal action"
            ),
        )
        return action.action_id
    def executing(self, tool=RECOVERY):
        identifier = self.create(tool)
        self.assertIsNotNone(
            self.manager.claim_action(identifier)
        )
        return identifier
    def interrupted(self, tool=RECOVERY):
        identifier = self.executing(tool)
        self.assertTrue(
            self.manager.mark_action_interrupted(
                identifier
            )
        )
        return identifier
    def status(self, identifier):
        return self.manager.get_action_status(
            identifier
        )
    def rows(self):
        with closing(
            sqlite3.connect(self.database)
        ) as connection:
            return connection.execute(
                """
                SELECT *
                FROM pending_actions
                ORDER BY action_id
                """
            ).fetchall()
    def call(
        self,
        method,
        path,
        headers=None,
        query=b"",
        body=b"",
    ):
        if headers is None:
            headers = self.valid_headers()
        status, response_headers, content = (
            self.request(
                method,
                path,
                headers=headers,
                query=query,
                body=body,
            )
        )
        return status, json.loads(content)
    def post(self, identifier, operation, **kwargs):
        return self.call(
            "POST",
            f"/permissions/{identifier}/{operation}",
            **kwargs,
        )
    def assert_no_execution(self):
        self.execute.assert_not_called()
        self.sync.assert_not_called()
        self.openai_client.assert_not_called()
    def assert_hidden(self, payload, identifier):
        text = json.dumps(payload)
        self.assertNotIn(identifier, text)
        self.assertNotIn(SECRET_MARKER, text)
        self.assertNotIn(RECOVERY, text)
    def assert_blocked(
        self,
        identifier,
        operation,
        expected_status,
    ):
        before = self.rows()
        status, payload = self.post(
            identifier,
            operation,
        )
        self.assertEqual(status, 404)
        self.assert_hidden(
            payload,
            identifier,
        )
        self.assertEqual(
            self.status(identifier),
            expected_status,
        )
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
        return payload
    # ======================================
    # PENDING LIST: 5 TESTS
    # ======================================
    def test_pending_empty(self):
        status, payload = self.call(
            "GET",
            PENDING,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            self.call("GET", PENDING)[1],
        )
        self.assertEqual(self.rows(), [])
        self.assert_no_execution()
    def test_pending_recovery_hidden(self):
        empty = self.call("GET", PENDING)[1]
        identifier = self.create()
        status, payload = self.call(
            "GET",
            PENDING,
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, empty)
        self.assert_hidden(payload, identifier)
    def test_pending_normal_visible(self):
        identifier = self.create(NORMAL)
        status, payload = self.call(
            "GET",
            PENDING,
        )
        self.assertEqual(status, 200)
        self.assertIn(
            identifier,
            json.dumps(payload),
        )
        self.assertIn(
            NORMAL,
            json.dumps(payload),
        )
    def test_pending_query_cannot_disable_filter(self):
        empty = self.call("GET", PENDING)[1]
        identifier = self.create()
        status, payload = self.call(
            "GET",
            PENDING,
            query=b"exclude_recovery=false",
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, empty)
        self.assert_hidden(payload, identifier)
    def test_pending_list_preserves_recovery(self):
        identifier = self.create()
        before = self.rows()
        for _ in range(3):
            status, payload = self.call(
                "GET",
                PENDING,
            )
            self.assertEqual(status, 200)
            self.assert_hidden(
                payload,
                identifier,
            )
        self.assertEqual(self.rows(), before)
        self.assertEqual(
            self.status(identifier),
            "pending",
        )
        self.assert_no_execution()
    # ======================================
    # INTERRUPTED LIST: 5 TESTS
    # ======================================
    def test_interrupted_empty(self):
        status, payload = self.call(
            "GET",
            INTERRUPTED,
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            payload,
            self.call("GET", INTERRUPTED)[1],
        )
        self.assertEqual(self.rows(), [])
        self.assert_no_execution()
    def test_interrupted_recovery_hidden(self):
        empty = self.call(
            "GET",
            INTERRUPTED,
        )[1]
        identifier = self.interrupted()
        status, payload = self.call(
            "GET",
            INTERRUPTED,
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, empty)
        self.assert_hidden(payload, identifier)
    def test_interrupted_normal_visible(self):
        identifier = self.interrupted(NORMAL)
        status, payload = self.call(
            "GET",
            INTERRUPTED,
        )
        self.assertEqual(status, 200)
        self.assertIn(
            identifier,
            json.dumps(payload),
        )
        self.assertIn(
            "interrupted",
            json.dumps(payload),
        )
    def test_interrupted_query_cannot_disable_filter(self):
        empty = self.call(
            "GET",
            INTERRUPTED,
        )[1]
        identifier = self.interrupted()
        status, payload = self.call(
            "GET",
            INTERRUPTED,
            query=b"exclude_recovery=false",
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, empty)
        self.assert_hidden(payload, identifier)
    def test_interrupted_list_preserves_recovery(self):
        identifier = self.interrupted()
        before = self.rows()
        for _ in range(3):
            status, payload = self.call(
                "GET",
                INTERRUPTED,
            )
            self.assertEqual(status, 200)
            self.assert_hidden(
                payload,
                identifier,
            )
        self.assertEqual(self.rows(), before)
        self.assertEqual(
            self.status(identifier),
            "interrupted",
        )
        self.assert_no_execution()
    # ======================================
    # CONFIRMATION: 8 TESTS
    # ======================================
    def test_confirm_pending_recovery_blocked(self):
        identifier = self.create()
        self.assert_blocked(
            identifier,
            "confirm",
            "pending",
        )
    def test_confirm_executing_recovery_blocked(self):
        identifier = self.executing()
        self.assert_blocked(
            identifier,
            "confirm",
            "executing",
        )
    def test_confirm_interrupted_recovery_blocked(self):
        identifier = self.interrupted()
        self.assert_blocked(
            identifier,
            "confirm",
            "interrupted",
        )
    def test_confirm_unknown_identifier(self):
        status, payload = self.post(
            UNKNOWN,
            "confirm",
        )
        self.assertEqual(status, 404)
        self.assert_no_execution()
    def test_confirm_normal_action(self):
        identifier = self.create(NORMAL)
        status, payload = self.post(
            identifier,
            "confirm",
        )
        self.assertEqual(status, 200)
        self.assertIsNone(
            self.status(identifier)
        )
        self.execute.assert_called_once()
    def test_confirm_normal_replay_denied(self):
        identifier = self.create(NORMAL)
        self.assertEqual(
            self.post(identifier, "confirm")[0],
            200,
        )
        self.assertEqual(
            self.post(identifier, "confirm")[0],
            404,
        )
        self.execute.assert_called_once()
    def test_confirm_recovery_query_bypass_denied(self):
        identifier = self.create()
        before = self.rows()
        status, payload = self.post(
            identifier,
            "confirm",
            query=b"exclude_recovery=false",
        )
        self.assertEqual(status, 404)
        self.assert_hidden(payload, identifier)
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    def test_confirm_recovery_indistinguishable_from_unknown(self):
        identifier = self.create()
        blocked = self.assert_blocked(
            identifier,
            "confirm",
            "pending",
        )
        status, missing = self.post(
            UNKNOWN,
            "confirm",
        )
        self.assertEqual(status, 404)
        self.assertEqual(blocked, missing)
    # ======================================
    # CANCELLATION: 6 TESTS
    # ======================================
    def test_cancel_pending_recovery_blocked(self):
        self.assert_blocked(
            self.create(),
            "cancel",
            "pending",
        )
    def test_cancel_executing_recovery_blocked(self):
        self.assert_blocked(
            self.executing(),
            "cancel",
            "executing",
        )
    def test_cancel_interrupted_recovery_blocked(self):
        self.assert_blocked(
            self.interrupted(),
            "cancel",
            "interrupted",
        )
    def test_cancel_normal_action(self):
        identifier = self.create(NORMAL)
        status, payload = self.post(
            identifier,
            "cancel",
        )
        self.assertEqual(status, 200)
        self.assertIsNone(
            self.status(identifier)
        )
        self.execute.assert_not_called()
    def test_cancel_unknown_identifier(self):
        self.assertEqual(
            self.post(UNKNOWN, "cancel")[0],
            404,
        )
        self.assert_no_execution()
    def test_cancel_recovery_indistinguishable_from_unknown(self):
        identifier = self.create()
        blocked = self.assert_blocked(
            identifier,
            "cancel",
            "pending",
        )
        status, missing = self.post(
            UNKNOWN,
            "cancel",
        )
        self.assertEqual(status, 404)
        self.assertEqual(blocked, missing)
    # ======================================
    # DISCARD: 6 TESTS
    # ======================================
    def test_discard_pending_recovery_blocked(self):
        self.assert_blocked(
            self.create(),
            "discard-interrupted",
            "pending",
        )
    def test_discard_executing_recovery_blocked(self):
        self.assert_blocked(
            self.executing(),
            "discard-interrupted",
            "executing",
        )
    def test_discard_interrupted_recovery_blocked(self):
        self.assert_blocked(
            self.interrupted(),
            "discard-interrupted",
            "interrupted",
        )
    def test_discard_normal_interrupted_action(self):
        identifier = self.interrupted(NORMAL)
        status, payload = self.post(
            identifier,
            "discard-interrupted",
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            payload["status"],
            "discarded_interrupted",
        )
        self.assertIs(
            payload["reexecuted"],
            False,
        )
        self.assertIsNone(
            self.status(identifier)
        )
        self.assert_no_execution()
    def test_discard_unknown_identifier(self):
        self.assertEqual(
            self.post(
                UNKNOWN,
                "discard-interrupted",
            )[0],
            404,
        )
        self.assert_no_execution()
    def test_discard_recovery_indistinguishable_from_unknown(self):
        identifier = self.interrupted()
        blocked = self.assert_blocked(
            identifier,
            "discard-interrupted",
            "interrupted",
        )
        status, missing = self.post(
            UNKNOWN,
            "discard-interrupted",
        )
        self.assertEqual(status, 404)
        self.assertEqual(blocked, missing)
    # ======================================
    # HTTP AUTHENTICATION: 5 TESTS
    # ======================================
    def test_authentication_pending_list(self):
        identifier = self.create()
        before = self.rows()
        status, payload = self.call(
            "GET",
            PENDING,
            headers=[],
        )
        self.assertEqual(status, 401)
        self.assert_hidden(payload, identifier)
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    def test_authentication_interrupted_list(self):
        identifier = self.interrupted()
        before = self.rows()
        status, payload = self.call(
            "GET",
            INTERRUPTED,
            headers=[],
        )
        self.assertEqual(status, 401)
        self.assert_hidden(payload, identifier)
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    def test_authentication_confirm(self):
        identifier = self.create(NORMAL)
        before = self.rows()
        self.assertEqual(
            self.post(
                identifier,
                "confirm",
                headers=[],
            )[0],
            401,
        )
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    def test_authentication_cancel(self):
        identifier = self.create(NORMAL)
        before = self.rows()
        self.assertEqual(
            self.post(
                identifier,
                "cancel",
                headers=[
                    (
                        b"authorization",
                        b"Bearer " + b"0" * 64,
                    )
                ],
            )[0],
            401,
        )
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    def test_authentication_discard(self):
        identifier = self.interrupted(NORMAL)
        before = self.rows()
        headers = self.valid_headers() * 2
        self.assertEqual(
            self.post(
                identifier,
                "discard-interrupted",
                headers=headers,
            )[0],
            401,
        )
        self.assertEqual(self.rows(), before)
        self.assert_no_execution()
    # ======================================
    # INTEGRITY AND ISOLATION: 5 TESTS
    # ======================================
    def test_integrity_database_isolation(self):
        self.assertTrue(
            self.database.is_file()
        )
        self.assertTrue(
            self.database.is_relative_to(
                self.directory.resolve()
            )
        )
        self.assertIs(
            self.module.permission_manager,
            self.manager,
        )
    def test_integrity_internal_recovery_access_preserved(self):
        identifier = self.create()
        action = self.manager.get_pending_action(
            identifier
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.tool_name,
            RECOVERY,
        )
        self.assertIsNone(
            self.manager.get_pending_action(
                identifier,
                exclude_recovery=True,
            )
        )
        self.assertEqual(
            self.manager.get_action_status(
                identifier
            ),
            "pending",
        )
        self.assertIsNone(
            self.manager.get_action_status(
                identifier,
                exclude_recovery=True,
            )
        )
    def test_integrity_repeated_recovery_requests(self):
        identifier = self.create()
        before = self.rows()
        for _ in range(3):
            for operation in (
                "confirm",
                "cancel",
                "discard-interrupted",
            ):
                self.assert_blocked(
                    identifier,
                    operation,
                    "pending",
                )
        self.assertEqual(self.rows(), before)
    def test_integrity_recovery_description_never_returned(self):
        identifier = self.create()
        for path in (PENDING, INTERRUPTED):
            status, payload = self.call(
                "GET",
                path,
            )
            self.assertEqual(status, 200)
            self.assert_hidden(
                payload,
                identifier,
            )
        for operation in (
            "confirm",
            "cancel",
            "discard-interrupted",
        ):
            self.assert_blocked(
                identifier,
                operation,
                "pending",
            )
    def test_integrity_no_recovery_storage_created(self):
        identifier = self.create()
        before = self.rows()
        for operation in (
            "confirm",
            "cancel",
            "discard-interrupted",
        ):
            self.assert_blocked(
                identifier,
                operation,
                "pending",
            )
        self.assertEqual(self.rows(), before)
        self.assertFalse(
            (
                self.database.parent
                / "recovery_authorizations.sqlite3"
            ).exists()
        )
        self.assertFalse(
            (
                self.database.parent
                / "transaction_journal"
            ).exists()
        )
        self.assert_no_execution()
del _fixture


if __name__ == "__main__":
    unittest.main()
