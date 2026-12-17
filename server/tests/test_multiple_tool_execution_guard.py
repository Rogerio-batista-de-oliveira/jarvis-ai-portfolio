import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import test_fastapi_authentication as auth_fixture
class MultipleToolExecutionGuardTests(unittest.TestCase):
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
            "synthetic-conversation"
        )
        self.manager = self.module.permission_manager
        self.manager.get_first_pending_action.return_value = None
        self.manager.get_first_executing_action.return_value = None
        self.manager.get_first_interrupted_action.return_value = None
        self.module.build_instructions = Mock(
            return_value="Synthetic instructions"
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
        self.manager.create_pending_action.return_value = (
            self.pending
        )
        self.dispatch = Mock(
            return_value={
                "success": True,
                "synthetic": True,
            }
        )
        self.module.execute_tool = self.dispatch
        self.model = self.module.client.responses.create
        self.persist = (
            self.module.client.conversations.items.create
        )
        self.model.reset_mock()
        self.persist.reset_mock()
    def call(self, name, arguments, identifier):
        if not isinstance(arguments, str):
            arguments = json.dumps(arguments)
        return SimpleNamespace(
            type="function_call",
            name=name,
            arguments=arguments,
            call_id=identifier,
        )
    def protected_call(self, identifier="protected-1"):
        return self.call(
            "create_file",
            {
                "path": "synthetic.txt",
                "content": "Synthetic content",
            },
            identifier,
        )
    def direct_call(self, identifier="direct-1"):
        return self.call(
            "system_info",
            {},
            identifier,
        )
    def edit_call(self, identifier="edit-1"):
        return self.call(
            "edit_file",
            {
                "path": "synthetic.txt",
                "content": "Updated content",
            },
            identifier,
        )
    def chat(self, calls, followup=None):
        initial = SimpleNamespace(
            output=list(calls),
            output_text="Synthetic initial response",
        )
        if followup is None:
            followup = SimpleNamespace(
                output=[],
                output_text="Synthetic completed response",
            )
        self.model.side_effect = [
            initial,
            followup,
        ]
        headers = list(self.valid_headers())
        headers.append(
            (b"content-type", b"application/json")
        )
        status, response_headers, body = self.request(
            "POST",
            "/chat",
            headers=headers,
            body=json.dumps(
                {"message": "Synthetic request"}
            ).encode("utf-8"),
        )
        self.assertEqual(status, 200)
        return json.loads(body)
    def outputs(self):
        result = []
        for call in self.persist.call_args_list:
            items = call.kwargs.get("items", [])
            for item in items:
                if item.get("type") == "function_call_output":
                    result.append(item)
        return result
    def assert_output_ids(self, identifiers):
        self.assertEqual(
            [
                item["call_id"]
                for item in self.outputs()
            ],
            identifiers,
        )
    def assert_blocked(self, identifier, error):
        matches = [
            item
            for item in self.outputs()
            if item["call_id"] == identifier
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(
            json.loads(matches[0]["output"]),
            {
                "success": False,
                "error": error,
            },
        )
    def assert_pending(self, response):
        self.assertEqual(
            response["status"],
            "pending_confirmation",
        )
        self.assertEqual(
            response["pending_action_id"],
            self.pending.action_id,
        )
    def assert_private(self, response):
        self.assertEqual(
            response["status"],
            "protected_operation_blocked",
        )
        self.assertIsNone(
            response["pending_action_id"]
        )
    def assert_completed(self, response):
        self.assertEqual(
            response["status"],
            "completed",
        )
    # GROUP 1 - REMAINING TOOL EXECUTION GUARD
    def test_01_protected_then_direct(self):
        response = self.chat([
            self.protected_call(),
            self.direct_call(),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        self.assert_blocked(
            "direct-1",
            "authorization_pending",
        )
    def test_02_protected_then_edit(self):
        response = self.chat([
            self.protected_call(),
            self.edit_call(),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        self.assert_blocked(
            "edit-1",
            "authorization_pending",
        )
    def test_03_protected_then_protected(self):
        response = self.chat([
            self.protected_call("first"),
            self.protected_call("second"),
        ])
        self.assert_pending(response)
        self.manager.create_pending_action.assert_called_once()
        self.assert_blocked(
            "second",
            "authorization_pending",
        )
    def test_04_direct_before_protected(self):
        response = self.chat([
            self.direct_call(),
            self.protected_call(),
        ])
        self.assert_pending(response)
        self.dispatch.assert_called_once_with(
            "system_info",
            {},
        )
    def test_05_direct_protected_direct(self):
        response = self.chat([
            self.direct_call("before"),
            self.protected_call(),
            self.direct_call("after"),
        ])
        self.assert_pending(response)
        self.dispatch.assert_called_once()
        self.assert_blocked(
            "after",
            "authorization_pending",
        )
    def test_06_multiple_remaining_direct_tools(self):
        response = self.chat([
            self.protected_call(),
            self.direct_call("a"),
            self.direct_call("b"),
            self.direct_call("c"),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        for identifier in ("a", "b", "c"):
            self.assert_blocked(
                identifier,
                "authorization_pending",
            )
    def test_07_memory_save_after_pending(self):
        response = self.chat([
            self.protected_call(),
            self.call(
                "memory_save",
                {
                    "content": "Synthetic memory",
                    "category": "test",
                },
                "memory",
            ),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        self.assert_blocked(
            "memory",
            "authorization_pending",
        )
    def test_08_delete_after_pending(self):
        response = self.chat([
            self.protected_call(),
            self.call(
                "delete_path",
                {"path": "synthetic.txt"},
                "delete",
            ),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        self.assert_blocked(
            "delete",
            "authorization_pending",
        )
    def test_09_invalid_json_after_pending(self):
        response = self.chat([
            self.protected_call(),
            self.call(
                "system_info",
                "{invalid",
                "invalid",
            ),
        ])
        self.assert_pending(response)
        self.assert_blocked(
            "invalid",
            "authorization_pending",
        )
    def test_10_unknown_tool_after_pending(self):
        response = self.chat([
            self.protected_call(),
            self.call(
                "unknown_tool",
                {},
                "unknown",
            ),
        ])
        self.assert_pending(response)
        self.dispatch.assert_not_called()
        self.assert_blocked(
            "unknown",
            "authorization_pending",
        )
    # GROUP 2 - AUTHORIZATION DUPLICATION PREVENTION
    def test_11_only_one_pending_creation(self):
        self.chat([
            self.protected_call("one"),
            self.protected_call("two"),
            self.protected_call("three"),
        ])
        self.manager.create_pending_action.assert_called_once()
    def test_12_existing_pending_at_chat_entry(self):
        self.manager.get_first_pending_action.return_value = (
            self.pending
        )
        response = self.chat([
            self.protected_call(),
        ])
        self.assert_pending(response)
        self.model.assert_not_called()
        self.manager.create_pending_action.assert_not_called()
    def test_13_unrelated_pending_discovered_in_loop(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("pending", self.pending),
        ):
            response = self.chat([
                self.direct_call(),
            ])
        self.assert_private(response)
        self.dispatch.assert_not_called()
    def test_14_executing_discovered_in_loop(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("executing", self.pending),
        ):
            response = self.chat([
                self.direct_call(),
            ])
        self.assert_private(response)
        self.dispatch.assert_not_called()
    def test_15_interrupted_discovered_in_loop(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("interrupted", self.pending),
        ):
            response = self.chat([
                self.protected_call(),
            ])
        self.assert_private(response)
        self.manager.create_pending_action.assert_not_called()
    def test_16_internal_action_discovered_in_loop(self):
        internal = SimpleNamespace(
            tool_name="execute_recovery_plan",
            action_id="private-recovery-id",
        )
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("pending", internal),
        ):
            response = self.chat([
                self.direct_call(),
            ])
        self.assert_private(response)
        self.dispatch.assert_not_called()
        self.assertNotIn(
            "private-recovery-id",
            json.dumps(response),
        )
    def test_17_lookup_failure_blocks_dispatch(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            side_effect=RuntimeError(
                "Synthetic lookup failure"
            ),
        ):
            response = self.chat([
                self.direct_call(),
            ])
        self.assert_private(response)
        self.dispatch.assert_not_called()
    def test_18_existing_action_not_reused(self):
        self.manager.get_first_pending_action.side_effect = [
            None,
            self.pending,
        ]
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=(None, None),
        ):
            response = self.chat([
                self.protected_call(),
            ])
        self.assert_private(response)
        self.manager.create_pending_action.assert_not_called()
    def test_19_creation_conflict_blocks_remaining(self):
        conflict = self.module.PendingActionConflictError(
            "synthetic-conflict-id"
        )
        self.manager.create_pending_action.side_effect = (
            conflict
        )
        response = self.chat([
            self.protected_call(),
            self.direct_call(),
        ])
        self.assert_private(response)
        self.dispatch.assert_not_called()
        self.manager.create_pending_action.assert_called_once()
    def test_20_private_created_action_not_exposed(self):
        self.manager.create_pending_action.return_value = (
            SimpleNamespace(
                tool_name="execute_recovery_plan",
                action_id="private-created-id",
            )
        )
        response = self.chat([
            self.protected_call(),
        ])
        self.assert_private(response)
        self.assertNotIn(
            "private-created-id",
            json.dumps(response),
        )
    # GROUP 3 - MODEL CONTINUATION CONTROL
    def test_21_single_protected_no_followup(self):
        self.chat([
            self.protected_call(),
        ])
        self.model.assert_called_once()
    def test_22_mixed_batch_no_followup(self):
        self.chat([
            self.direct_call(),
            self.protected_call(),
            self.direct_call("last"),
        ])
        self.model.assert_called_once()
    def test_23_multiple_protected_no_followup(self):
        self.chat([
            self.protected_call("a"),
            self.protected_call("b"),
        ])
        self.model.assert_called_once()
    def test_24_direct_only_allows_followup(self):
        response = self.chat([
            self.direct_call(),
        ])
        self.assert_completed(response)
        self.assertEqual(
            self.model.call_count,
            2,
        )
    def test_25_empty_batch_completes(self):
        response = self.chat([])
        self.assert_completed(response)
        self.model.assert_called_once()
        self.dispatch.assert_not_called()
    def test_26_private_block_no_followup(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("pending", self.pending),
        ):
            self.chat([
                self.direct_call(),
            ])
        self.model.assert_called_once()
    def test_27_pending_created_during_generation(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            return_value=("pending", self.pending),
        ):
            response = self.chat([])
        self.assert_private(response)
        self.model.assert_called_once()
    def test_28_post_batch_pending_blocks_followup(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            side_effect=[
                (None, None),
                ("pending", self.pending),
            ],
        ):
            response = self.chat([
                self.direct_call(),
            ])
        self.assert_private(response)
        self.dispatch.assert_called_once()
        self.model.assert_called_once()
    def test_29_post_batch_different_action_blocks(self):
        other = SimpleNamespace(
            tool_name="create_file",
            action_id="different-action-id",
        )
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            side_effect=[
                (None, None),
                ("pending", other),
            ],
        ):
            response = self.chat([
                self.protected_call(),
            ])
        self.assert_private(response)
        self.model.assert_called_once()
    def test_30_post_batch_executing_blocks(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            side_effect=[
                (None, None),
                ("executing", self.pending),
            ],
        ):
            response = self.chat([
                self.protected_call(),
            ])
        self.assert_private(response)
        self.model.assert_called_once()
    # GROUP 4 - OUTPUT INTEGRITY AND COMPATIBILITY
    def test_31_all_call_ids_preserved(self):
        self.chat([
            self.direct_call("one"),
            self.protected_call("two"),
            self.direct_call("three"),
        ])
        self.assert_output_ids([
            "one",
            "two",
            "three",
        ])
    def test_32_blocked_output_has_no_action_id(self):
        self.chat([
            self.protected_call(),
            self.direct_call(),
        ])
        self.assert_blocked(
            "direct-1",
            "authorization_pending",
        )
    def test_33_outputs_persisted_before_return(self):
        response = self.chat([
            self.protected_call(),
        ])
        self.assert_pending(response)
        self.persist.assert_called_once()
        self.assert_output_ids([
            "protected-1",
        ])
    def test_34_direct_result_preserved(self):
        self.chat([
            self.direct_call(),
        ])
        self.assertEqual(
            json.loads(
                self.outputs()[0]["output"]
            ),
            {
                "success": True,
                "synthetic": True,
            },
        )
    def test_35_multiple_direct_tools_still_execute(self):
        response = self.chat([
            self.direct_call("a"),
            self.direct_call("b"),
            self.direct_call("c"),
        ])
        self.assert_completed(response)
        self.assertEqual(
            self.dispatch.call_count,
            3,
        )
        self.assert_output_ids([
            "a",
            "b",
            "c",
        ])
    def test_36_invalid_tool_does_not_create_pending(self):
        self.chat([
            self.call(
                "unknown_tool",
                {},
                "invalid",
            ),
        ])
        self.manager.create_pending_action.assert_not_called()
        self.dispatch.assert_not_called()
    def test_37_invalid_tool_before_valid_protected(self):
        response = self.chat([
            self.call(
                "unknown_tool",
                {},
                "invalid",
            ),
            self.protected_call(),
        ])
        self.assert_pending(response)
        self.manager.create_pending_action.assert_called_once()
        self.assert_output_ids([
            "invalid",
            "protected-1",
        ])
    def test_38_invalid_protected_arguments_do_not_execute(self):
        self.chat([
            self.call(
                "create_file",
                {},
                "invalid",
            ),
        ])
        self.manager.create_pending_action.assert_not_called()
        self.dispatch.assert_not_called()
    def test_39_internal_tool_never_dispatched(self):
        self.chat([
            self.call(
                "execute_recovery_plan",
                {},
                "internal",
            ),
        ])
        self.dispatch.assert_not_called()
        self.manager.create_pending_action.assert_not_called()
    def test_40_same_pending_action_remains_valid(self):
        with patch.object(
            self.module,
            "_get_chat_authorization_blocker",
            side_effect=[
                (None, None),
                ("pending", self.pending),
            ],
        ):
            response = self.chat([
                self.protected_call(),
            ])
        self.assert_pending(response)
        self.model.assert_called_once()
        self.manager.create_pending_action.assert_called_once()
if __name__ == "__main__":
    unittest.main()
