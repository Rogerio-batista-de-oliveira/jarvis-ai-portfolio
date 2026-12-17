import json
import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, patch
import test_fastapi_authentication as auth_fixture
from security.tool_validation import (
    ToolArgumentValidator,
    ToolValidationError,
)
from security.tool_policy import (
    ALLOWED_TOOLS,
    CONFIRMATION_TOOLS,
    DIRECT_TOOLS,
)
class SecureDispatchIntegrationTests(unittest.TestCase):
    _fixture_setup = (
        auth_fixture.FastAPIAuthenticationTests.setUp
    )
    load_server = (
        auth_fixture.FastAPIAuthenticationTests.load_server
    )
    valid_headers = (
        auth_fixture.FastAPIAuthenticationTests.valid_headers
    )
    request = (
        auth_fixture.FastAPIAuthenticationTests.request
    )
    def setUp(self):
        self._fixture_setup()
        self.module.conversation_id = (
            "synthetic-conversation"
        )
        self.permission_manager.get_first_pending_action.return_value = None
        self.permission_manager.get_first_executing_action.return_value = None
        self.permission_manager.get_first_interrupted_action.return_value = None
        self.module.build_instructions = Mock(
            return_value="Synthetic test instructions"
        )
        self.memory_tools.memory_save = Mock(
            return_value={"success": True}
        )
        self.pending = SimpleNamespace(
            action_id="synthetic-action-id",
            tool_name="create_file",
            arguments={
                "path": "synthetic.txt",
                "content": "Synthetic content",
            },
            description="Synthetic protected action",
        )
        self.permission_manager.create_pending_action.return_value = (
            self.pending
        )
        self.permission_manager.mark_action_interrupted.return_value = True
        self.permission_manager.complete_action.return_value = True
        self.module.sync_authorization_result = Mock(
            return_value=True
        )
    def assert_validation_failure(self, result):
        self.assertEqual(
            result,
            {
                "success": False,
                "error": "tool_validation_failed",
            },
        )
    def blocked_execution(self, name, arguments):
        result = self.module.execute_tool(
            name,
            arguments,
        )
        self.assert_validation_failure(result)
        self.assertEqual(
            self.memory_tools.mock_calls,
            [],
        )
        self.assertEqual(
            self.permission_manager.mock_calls,
            [],
        )
        self.assertEqual(
            self.openai_client.mock_calls,
            [],
        )
    def chat_call(self, name, raw_arguments):
        function_call = SimpleNamespace(
            type="function_call",
            name=name,
            arguments=raw_arguments,
            call_id="synthetic-call-id",
        )
        first_response = SimpleNamespace(
            output=[function_call],
            output_text="",
        )
        final_response = SimpleNamespace(
            output=[],
            output_text="Synthetic response",
        )
        self.openai_client.responses.create.side_effect = [
            first_response,
            final_response,
        ]
        headers = self.valid_headers() + [
            (
                b"content-type",
                b"application/json",
            )
        ]
        status, _, body = self.request(
            "POST",
            "/chat",
            headers=headers,
            body=json.dumps(
                {
                    "message": "Synthetic request",
                }
            ).encode("utf-8"),
        )
        self.assertEqual(
            status,
            200,
            body,
        )
        self.openai_client.conversations.items.create.assert_called_once()
        call = (
            self.openai_client
            .conversations.items.create.call_args
        )
        outputs = call.kwargs["items"]
        self.assertEqual(len(outputs), 1)
        self.assertEqual(
            outputs[0]["type"],
            "function_call_output",
        )
        self.assertEqual(
            outputs[0]["call_id"],
            "synthetic-call-id",
        )
        return (
            json.loads(body),
            json.loads(outputs[0]["output"]),
        )
    def blocked_chat(self, name, raw_arguments):
        with patch.object(
            self.module,
            "execute_tool",
            side_effect=AssertionError(
                "Invalid request reached execution"
            ),
        ) as execution:
            payload, output = self.chat_call(
                name,
                raw_arguments,
            )
        self.assert_validation_failure(output)
        self.assertEqual(
            payload["status"],
            "completed",
        )
        execution.assert_not_called()
        self.permission_manager.create_pending_action.assert_not_called()
        self.permission_manager.requires_confirmation.assert_not_called()
    def confirm(self, arguments):
        self.pending.arguments = arguments
        self.permission_manager.claim_action.return_value = (
            self.pending
        )
        status, _, body = self.request(
            "POST",
            "/permissions/synthetic-action-id/confirm",
            headers=self.valid_headers(),
        )
        return status, json.loads(body)
    # ======================================
    # STARTUP AND REGISTRY: 5 TESTS
    # ======================================
    def test_01_validator_initialized(self):
        self.assertIsInstance(
            self.module.tool_argument_validator,
            ToolArgumentValidator,
        )
    def test_02_registry_contains_exact_tools(self):
        self.assertEqual(
            {
                item["name"]
                for item in self.module.ALL_TOOL_DEFINITIONS
            },
            ALLOWED_TOOLS,
        )
        self.assertEqual(
            len(self.module.ALL_TOOL_DEFINITIONS),
            17,
        )
    def test_03_registry_policy_partition(self):
        self.assertEqual(len(DIRECT_TOOLS), 9)
        self.assertEqual(
            len(CONFIRMATION_TOOLS),
            8,
        )
        self.assertFalse(
            DIRECT_TOOLS & CONFIRMATION_TOOLS
        )
        self.assertEqual(
            DIRECT_TOOLS | CONFIRMATION_TOOLS,
            ALLOWED_TOOLS,
        )
    def test_04_invalid_registry_blocks_startup(self):
        with patch(
            "security.tool_validation.ToolArgumentValidator",
            side_effect=ToolValidationError(
                "Synthetic registry failure"
            ),
        ):
            with self.assertRaises(
                ToolValidationError
            ):
                self.load_server(
                    self.environment
                )
    def test_05_registry_excludes_internal_recovery(self):
        names = {
            item["name"]
            for item in self.module.ALL_TOOL_DEFINITIONS
        }
        self.assertNotIn(
            "execute_recovery_plan",
            names,
        )
    # ======================================
    # DIRECT EXECUTION GUARDS: 8 TESTS
    # ======================================
    def test_06_unknown_tool_denied(self):
        self.blocked_execution(
            "unknown_tool",
            {},
        )
    def test_07_recovery_tool_denied(self):
        self.blocked_execution(
            "execute_recovery_plan",
            {},
        )
    def test_08_case_modified_tool_denied(self):
        self.blocked_execution(
            "SYSTEM_INFO",
            {},
        )
    def test_09_whitespace_tool_denied(self):
        self.blocked_execution(
            "system_info ",
            {},
        )
    def test_10_null_tool_denied(self):
        self.blocked_execution(
            None,
            {},
        )
    def test_11_list_tool_denied(self):
        self.blocked_execution(
            ["system_info"],
            {},
        )
    def test_12_empty_tool_denied(self):
        self.blocked_execution(
            "",
            {},
        )
    def test_13_unexpected_system_info_argument(self):
        self.blocked_execution(
            "system_info",
            {"unexpected": True},
        )
    # ======================================
    # INVALID ARGUMENTS: 10 TESTS
    # ======================================
    def test_14_missing_create_file_content(self):
        self.blocked_execution(
            "create_file",
            {"path": "synthetic.txt"},
        )
    def test_15_null_create_file_path(self):
        self.blocked_execution(
            "create_file",
            {
                "path": None,
                "content": "Synthetic",
            },
        )
    def test_16_boolean_memory_identifier(self):
        self.blocked_execution(
            "memory_delete",
            {"memory_id": True},
        )
    def test_17_string_memory_identifier(self):
        self.blocked_execution(
            "memory_delete",
            {"memory_id": "1"},
        )
    def test_18_directory_limit_below_minimum(self):
        self.blocked_execution(
            "list_directory",
            {
                "path": "synthetic",
                "limit": 0,
            },
        )
    def test_19_directory_limit_above_maximum(self):
        self.blocked_execution(
            "list_directory",
            {
                "path": "synthetic",
                "limit": 201,
            },
        )
    def test_20_unknown_memory_argument(self):
        self.blocked_execution(
            "memory_save",
            {
                "content": "Synthetic",
                "category": "test",
                "unexpected": True,
            },
        )
    def test_21_non_dictionary_arguments(self):
        self.blocked_execution(
            "system_info",
            [],
        )
    def test_22_nested_argument_denied(self):
        self.blocked_execution(
            "path_exists",
            {"path": {"value": "synthetic"}},
        )
    def test_23_oversized_content_denied(self):
        self.blocked_execution(
            "create_file",
            {
                "path": "synthetic.txt",
                "content": "x" * 1048577,
            },
        )
    # ======================================
    # CONFIRMATION SECURITY: 8 TESTS
    # ======================================
    def test_24_confirm_missing_content(self):
        status, payload = self.confirm(
            {"path": "synthetic.txt"}
        )
        self.assertEqual(status, 409)
        self.assert_validation_failure(
            payload["detail"]["result"]
        )
        self.permission_manager.mark_action_interrupted.assert_called_once_with(
            "synthetic-action-id"
        )
        self.permission_manager.complete_action.assert_not_called()
        self.module.sync_authorization_result.assert_not_called()
    def test_25_confirm_null_path(self):
        status, payload = self.confirm(
            {
                "path": None,
                "content": "Synthetic",
            }
        )
        self.assertEqual(status, 409)
        self.assert_validation_failure(
            payload["detail"]["result"]
        )
        self.permission_manager.complete_action.assert_not_called()
    def test_26_confirm_unexpected_argument(self):
        status, payload = self.confirm(
            {
                "path": "synthetic.txt",
                "content": "Synthetic",
                "extra": True,
            }
        )
        self.assertEqual(status, 409)
        self.assert_validation_failure(
            payload["detail"]["result"]
        )
    def test_27_confirm_invalid_content_type(self):
        status, payload = self.confirm(
            {
                "path": "synthetic.txt",
                "content": 123,
            }
        )
        self.assertEqual(status, 409)
        self.assert_validation_failure(
            payload["detail"]["result"]
        )
    def test_28_confirm_uses_filtered_claim(self):
        self.confirm(
            {"path": "synthetic.txt"}
        )
        self.permission_manager.claim_action.assert_called_once_with(
            "synthetic-action-id",
            exclude_recovery=True,
        )
    def test_29_invalid_confirmation_not_synchronized(self):
        self.confirm({})
        self.module.sync_authorization_result.assert_not_called()
        self.openai_client.responses.create.assert_not_called()
    def test_30_valid_protected_chat_requires_confirmation(self):
        with patch.object(
            self.module,
            "execute_tool",
            side_effect=AssertionError(
                "Protected tool executed before confirmation"
            ),
        ) as execution:
            payload, output = self.chat_call(
                "create_file",
                json.dumps(
                    self.pending.arguments
                ),
            )
        self.assertEqual(
            payload["status"],
            "pending_confirmation",
        )
        self.assertEqual(
            output["status"],
            "pending_confirmation",
        )
        execution.assert_not_called()
        self.permission_manager.create_pending_action.assert_called_once()
        arguments = (
            self.permission_manager
            .create_pending_action.call_args.kwargs
        )
        self.assertEqual(
            arguments["tool_name"],
            "create_file",
        )
        self.assertEqual(
            arguments["arguments"],
            self.pending.arguments,
        )
    def test_31_valid_direct_chat_not_pending(self):
        result = {
            "success": True,
            "synthetic": True,
        }
        with patch.object(
            self.module,
            "execute_tool",
            return_value=result,
        ) as execution:
            payload, output = self.chat_call(
                "system_info",
                "{}",
            )
        execution.assert_called_once_with(
            "system_info",
            {},
        )
        self.assertEqual(output, result)
        self.assertEqual(
            payload["status"],
            "completed",
        )
        self.permission_manager.create_pending_action.assert_not_called()
    # ======================================
    # MODEL FUNCTION CALLS: 9 TESTS
    # ======================================
    def test_32_chat_unknown_tool_denied(self):
        self.blocked_chat(
            "unknown_tool",
            "{}",
        )
    def test_33_chat_recovery_tool_denied(self):
        self.blocked_chat(
            "execute_recovery_plan",
            "{}",
        )
    def test_34_chat_malformed_json_denied(self):
        self.blocked_chat(
            "system_info",
            "{",
        )
    def test_35_chat_duplicate_json_key_denied(self):
        self.blocked_chat(
            "create_file",
            '{"path":"a","path":"b","content":"x"}',
        )
    def test_36_chat_non_object_json_denied(self):
        self.blocked_chat(
            "system_info",
            "[]",
        )
    def test_37_chat_missing_required_field_denied(self):
        self.blocked_chat(
            "create_file",
            '{"path":"synthetic.txt"}',
        )
    def test_38_chat_boolean_integer_denied(self):
        self.blocked_chat(
            "memory_delete",
            '{"memory_id":true}',
        )
    def test_39_chat_nonfinite_number_denied(self):
        self.blocked_chat(
            "list_quarantine",
            '{"limit":NaN}',
        )
    def test_40_chat_unknown_argument_denied(self):
        self.blocked_chat(
            "system_info",
            '{"unexpected":"synthetic"}',
        )
if __name__ == "__main__":
    unittest.main()
