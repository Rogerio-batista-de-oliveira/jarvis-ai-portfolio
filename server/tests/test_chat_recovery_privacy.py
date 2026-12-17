
import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from types import SimpleNamespace
from unittest.mock import Mock, patch
import test_fastapi_authentication as auth_fixture
from permissions.permission_manager import PendingActionConflictError
PRIVATE_ID = "SYNTHETIC-PRIVATE-ACTION-ID"
PRIVATE_DESCRIPTION = "SYNTHETIC-PRIVATE-DESCRIPTION"
PRIVATE_PLAN = "SYNTHETIC-PRIVATE-RECOVERY-PLAN"
PRIVATE_PATH = "SYNTHETIC-PRIVATE-PATH"
PRIVATE_ERROR = "SYNTHETIC-PRIVATE-EXCEPTION"
class ChatRecoveryPrivacyTests(unittest.TestCase):
    _fixture_setup = (
        auth_fixture.FastAPIAuthenticationTests.setUp
    )
    load_server = (
        auth_fixture.FastAPIAuthenticationTests.load_server
    )
    request = (
        auth_fixture.FastAPIAuthenticationTests.request
    )
    valid_headers = (
        auth_fixture.FastAPIAuthenticationTests.valid_headers
    )
    def setUp(self):
        self._fixture_setup()
        self.module.conversation_id = (
            "synthetic-privacy-conversation"
        )
        self.manager = self.module.permission_manager
        self.manager.get_first_pending_action.return_value = None
        self.manager.get_first_executing_action.return_value = None
        self.manager.get_first_interrupted_action.return_value = None
        self.module.build_instructions = Mock(
            return_value="Synthetic instructions"
        )
        self.model = self.module.client.responses.create
        self.items = (
            self.module.client.conversations.items.create
        )
        self.model.reset_mock()
        self.items.reset_mock()
        self.module.execute_tool = Mock(
            return_value={
                "success": True,
                "synthetic": True,
            }
        )
        self.private_action = self.make_action(
            "execute_recovery_plan"
        )
        self.ordinary_action = SimpleNamespace(
            action_id="synthetic-ordinary-action",
            tool_name="create_file",
            description="Synthetic ordinary action",
            arguments={
                "path": "synthetic.txt",
                "content": "Synthetic content",
            },
        )
        self.manager.create_pending_action.return_value = (
            self.ordinary_action
        )
    def make_action(self, tool_name):
        return SimpleNamespace(
            action_id=PRIVATE_ID,
            tool_name=tool_name,
            description=PRIVATE_DESCRIPTION,
            arguments={
                "plan": PRIVATE_PLAN,
                "path": PRIVATE_PATH,
            },
        )
    def assert_no_private_data(self, value):
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        value = str(value)
        for marker in (
            PRIVATE_ID,
            PRIVATE_DESCRIPTION,
            PRIVATE_PLAN,
            PRIVATE_PATH,
            PRIVATE_ERROR,
            "execute_recovery_plan",
        ):
            self.assertNotIn(marker, value)
    def assert_private_response(self, result):
        self.assertEqual(
            result.status,
            "protected_operation_blocked",
        )
        self.assertIsNone(
            result.pending_action_id
        )
        self.assert_no_private_data(
            result.model_dump_json()
        )
    def chat_request(self):
        headers = list(
            self.valid_headers()
        )
        headers.append(
            (
                b"content-type",
                b"application/json",
            )
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout):
            with redirect_stderr(stderr):
                status, _, body = self.request(
                    "POST",
                    "/chat",
                    headers=headers,
                    body=json.dumps(
                        {
                            "message":
                                "Synthetic privacy request"
                        }
                    ).encode("utf-8"),
                )
        self.assertEqual(status, 200)
        self.assert_no_private_data(body)
        self.assert_no_private_data(
            stdout.getvalue()
        )
        self.assert_no_private_data(
            stderr.getvalue()
        )
        self.assert_no_private_data(
            self.items.call_args_list
        )
        return json.loads(body)
    def assert_blocked_chat(self):
        result = self.chat_request()
        self.assertEqual(
            result["status"],
            "protected_operation_blocked",
        )
        self.assertIsNone(
            result["pending_action_id"]
        )
        self.module.execute_tool.assert_not_called()
        return result
    def initial_blocker(self, method, action):
        getattr(
            self.manager,
            method,
        ).return_value = action
        result = self.assert_blocked_chat()
        self.model.assert_not_called()
        self.items.assert_not_called()
        self.manager.create_pending_action.assert_not_called()
        return result
    def model_calls(self, *names):
        calls = []
        for index, name in enumerate(names):
            arguments = {}
            if name == "create_file":
                arguments = {
                    "path": "synthetic.txt",
                    "content": "Synthetic content",
                }
            calls.append(
                SimpleNamespace(
                    type="function_call",
                    name=name,
                    arguments=json.dumps(arguments),
                    call_id=f"synthetic-call-{index}",
                )
            )
        self.model.side_effect = [
            SimpleNamespace(
                output=calls,
                output_text="",
            ),
            SimpleNamespace(
                output=[],
                output_text="Synthetic completed response",
            ),
        ]
    def assert_blocked_outputs(self, count):
        self.items.assert_called_once()
        items = self.items.call_args.kwargs["items"]
        self.assertEqual(len(items), count)
        for item in items:
            self.assertEqual(
                item["type"],
                "function_call_output",
            )
            output = json.loads(
                item["output"]
            )
            self.assertEqual(
                output,
                {
                    "success": False,
                    "error": "protected_operation_blocked",
                },
            )
        self.assertEqual(
            self.model.call_count,
            1,
        )
    # ======================================
    # VISIBILITY POLICY
    # ======================================
    def test_01_recovery_action_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.private_action
            )
        )
    def test_02_unknown_action_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.make_action("unknown_tool")
            )
        )
    def test_03_direct_action_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.make_action("system_info")
            )
        )
    def test_04_uppercase_recovery_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.make_action("EXECUTE_RECOVERY_PLAN")
            )
        )
    def test_05_whitespace_name_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.make_action(" create_file")
            )
        )
    def test_06_none_action_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(None)
        )
    def test_07_missing_tool_name_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                SimpleNamespace()
            )
        )
    def test_08_invalid_tool_name_type_hidden(self):
        self.assertFalse(
            self.module._is_chat_visible_action(
                self.make_action(["create_file"])
            )
        )
    def test_09_ordinary_action_visible(self):
        self.assertTrue(
            self.module._is_chat_visible_action(
                self.ordinary_action
            )
        )
    def test_10_all_confirmation_tools_visible(self):
        for name in (
            "memory_delete",
            "create_file",
            "edit_file",
            "create_directory",
            "move_path",
            "delete_path",
            "restore_path",
            "restore_original_path",
        ):
            with self.subTest(tool=name):
                self.assertTrue(
                    self.module._is_chat_visible_action(
                        self.make_action(name)
                    )
                )
    # ======================================
    # RESPONSE PRIVACY
    # ======================================
    def test_11_private_response_constant(self):
        first = self.module._private_authorization_response()
        second = self.module._private_authorization_response()
        self.assert_private_response(first)
        self.assertEqual(
            first.model_dump(),
            second.model_dump(),
        )
    def test_12_pending_recovery_response_hidden(self):
        self.assert_private_response(
            self.module.pending_action_response(
                self.private_action
            )
        )
    def test_13_pending_unknown_response_hidden(self):
        self.assert_private_response(
            self.module.pending_action_response(
                self.make_action("unknown_tool")
            )
        )
    def test_14_pending_direct_response_hidden(self):
        self.assert_private_response(
            self.module.pending_action_response(
                self.make_action("system_info")
            )
        )
    def test_15_pending_none_response_hidden(self):
        self.assert_private_response(
            self.module.pending_action_response(None)
        )
    def test_16_ordinary_pending_response_preserved(self):
        result = self.module.pending_action_response(
            self.ordinary_action
        )
        self.assertEqual(
            result.status,
            "pending_confirmation",
        )
        self.assertEqual(
            result.pending_action_id,
            self.ordinary_action.action_id,
        )
        self.assertIn(
            self.ordinary_action.description,
            result.response,
        )
    # ======================================
    # MODEL SYNCHRONIZATION PRIVACY
    # ======================================
    def test_17_recovery_confirmation_not_synchronized(self):
        result = self.module.sync_authorization_result(
            self.private_action,
            "confirmed",
            {"plan": PRIVATE_PLAN},
        )
        self.assertIs(result, False)
        self.items.assert_not_called()
    def test_18_recovery_cancellation_not_synchronized(self):
        result = self.module.sync_authorization_result(
            self.private_action,
            "cancelled",
        )
        self.assertIs(result, False)
        self.items.assert_not_called()
    def test_19_unknown_action_not_synchronized(self):
        self.assertIs(
            self.module.sync_authorization_result(
                self.make_action("unknown_tool"),
                "confirmed",
            ),
            False,
        )
        self.items.assert_not_called()
    def test_20_direct_action_not_synchronized(self):
        self.assertIs(
            self.module.sync_authorization_result(
                self.make_action("system_info"),
                "cancelled",
            ),
            False,
        )
        self.items.assert_not_called()
    def test_21_missing_action_not_synchronized(self):
        self.assertIs(
            self.module.sync_authorization_result(
                None,
                "confirmed",
            ),
            False,
        )
        self.items.assert_not_called()
    def test_22_ordinary_confirmation_synchronized(self):
        result = self.module.sync_authorization_result(
            self.ordinary_action,
            "confirmed",
            {"success": True},
        )
        self.assertIs(result, True)
        self.items.assert_called_once()
        self.assertIn(
            self.ordinary_action.action_id,
            str(self.items.call_args),
        )
    def test_23_ordinary_cancellation_synchronized(self):
        result = self.module.sync_authorization_result(
            self.ordinary_action,
            "cancelled",
        )
        self.assertIs(result, True)
        self.items.assert_called_once()
    def test_24_sync_exception_log_sanitized(self):
        self.items.side_effect = RuntimeError(
            PRIVATE_ERROR
        )
        output = io.StringIO()
        with redirect_stdout(output):
            result = self.module.sync_authorization_result(
                self.ordinary_action,
                "confirmed",
            )
        self.assertIs(result, False)
        self.assert_no_private_data(
            output.getvalue()
        )
    # ======================================
    # INITIAL CHAT BLOCKERS
    # ======================================
    def test_25_pending_recovery_blocks_chat(self):
        self.initial_blocker(
            "get_first_pending_action",
            self.private_action,
        )
    def test_26_executing_recovery_blocks_chat(self):
        self.initial_blocker(
            "get_first_executing_action",
            self.private_action,
        )
    def test_27_interrupted_recovery_blocks_chat(self):
        self.initial_blocker(
            "get_first_interrupted_action",
            self.private_action,
        )
    def test_28_unknown_pending_action_blocks_chat(self):
        self.initial_blocker(
            "get_first_pending_action",
            self.make_action("unknown_tool"),
        )
    def test_29_direct_pending_action_blocks_chat(self):
        self.initial_blocker(
            "get_first_pending_action",
            self.make_action("system_info"),
        )
    def test_30_malformed_pending_action_blocks_chat(self):
        self.initial_blocker(
            "get_first_pending_action",
            SimpleNamespace(
                description=PRIVATE_DESCRIPTION
            ),
        )
    def test_31_pending_lookup_failure_blocks_chat(self):
        self.manager.get_first_pending_action.side_effect = (
            RuntimeError(PRIVATE_ERROR)
        )
        self.assert_blocked_chat()
        self.model.assert_not_called()
        self.items.assert_not_called()
    def test_32_executing_lookup_failure_blocks_chat(self):
        self.manager.get_first_executing_action.side_effect = (
            RuntimeError(PRIVATE_ERROR)
        )
        self.assert_blocked_chat()
        self.model.assert_not_called()
    def test_33_interrupted_lookup_failure_blocks_chat(self):
        self.manager.get_first_interrupted_action.side_effect = (
            RuntimeError(PRIVATE_ERROR)
        )
        self.assert_blocked_chat()
        self.model.assert_not_called()
    def test_34_ordinary_pending_chat_preserved(self):
        self.manager.get_first_pending_action.return_value = (
            self.ordinary_action
        )
        result = self.chat_request()
        self.assertEqual(
            result["status"],
            "pending_confirmation",
        )
        self.assertEqual(
            result["pending_action_id"],
            self.ordinary_action.action_id,
        )
        self.model.assert_not_called()
    # ======================================
    # MID-REQUEST PRIVACY
    # ======================================
    def test_35_recovery_appears_before_direct_tool(self):
        self.model_calls("system_info")
        self.manager.get_first_pending_action.side_effect = [
            None,
            self.private_action,
        ]
        self.assert_blocked_chat()
        self.assert_blocked_outputs(1)
    def test_36_recovery_blocks_remaining_tool_batch(self):
        self.model_calls(
            "system_info",
            "create_file",
            "system_info",
        )
        self.manager.get_first_pending_action.side_effect = [
            None,
            self.private_action,
        ]
        self.assert_blocked_chat()
        self.assert_blocked_outputs(3)
        self.manager.create_pending_action.assert_not_called()
    def test_37_recovery_detected_during_pending_reuse(self):
        self.model_calls("create_file")
        self.manager.get_first_pending_action.side_effect = [
            None,
            None,
            self.private_action,
        ]
        self.assert_blocked_chat()
        self.assert_blocked_outputs(1)
        self.manager.create_pending_action.assert_not_called()
    def test_38_private_creation_result_hidden(self):
        self.model_calls("create_file")
        self.manager.create_pending_action.return_value = (
            self.private_action
        )
        self.assert_blocked_chat()
        self.assert_blocked_outputs(1)
    def test_39_pending_conflict_details_hidden(self):
        self.model_calls("create_file")
        self.manager.create_pending_action.side_effect = (
            PendingActionConflictError(PRIVATE_ID)
        )
        self.assert_blocked_chat()
        self.assert_blocked_outputs(1)
    def test_40_recovery_appears_before_completed_response(self):
        self.model.return_value = SimpleNamespace(
            output=[],
            output_text="Synthetic completed response",
        )
        self.manager.get_first_pending_action.side_effect = [
            None,
            self.private_action,
        ]
        self.assert_blocked_chat()
        self.assertEqual(
            self.model.call_count,
            1,
        )
        self.items.assert_not_called()
if __name__ == "__main__":
    unittest.main()
