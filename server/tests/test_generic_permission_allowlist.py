"""Security regression tests for generic permission allowlisting."""
import importlib.util
import shutil
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from uuid import uuid4
from security.tool_policy import (
    CONFIRMATION_TOOLS,
    is_generic_permission_tool,
)
SERVER_ROOT = Path(__file__).resolve().parents[1]
MANAGER_SOURCE = (
    SERVER_ROOT
    / "permissions"
    / "permission_manager.py"
)
ALLOWED = (
    "create_directory",
    "create_file",
    "delete_path",
    "edit_file",
    "memory_delete",
    "move_path",
    "restore_original_path",
    "restore_path",
)
RECOVERY = "execute_recovery_plan"
UNKNOWN = "unknown_tool"
DIRECT = "system_info"
ALTERED = (
    "CREATE_FILE",
    "Create_File",
    "create_file ",
    " create_file",
    "create_file\x00",
    "create_file\u200b",
    "security.create_file",
    "",
    "create_file\n",
    "create_file\t",
)
class GenericPermissionAllowlistTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(
            prefix="jarvis_allowlist_test_"
        )
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.server = self.root / "server"
        permissions = self.server / "permissions"
        permissions.mkdir(parents=True)
        destination = (
            permissions
            / "permission_manager.py"
        )
        shutil.copy2(
            MANAGER_SOURCE,
            destination,
        )
        name = (
            "_isolated_permission_allowlist_"
            + uuid4().hex
        )
        spec = importlib.util.spec_from_file_location(
            name,
            destination,
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(
            spec
        )
        sys.modules[name] = module
        self.addCleanup(
            sys.modules.pop,
            name,
            None,
        )
        spec.loader.exec_module(module)
        self.manager = module.PermissionManager()
        self.database = Path(
            self.manager.database_path
        ).resolve()
        self.assertTrue(
            self.database.is_relative_to(
                self.root
            )
        )
        self.assertEqual(
            self.database,
            self.server / "data/jarvis_memory.db",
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
    def clear_actions(self):
        # This database belongs exclusively
        # to the current temporary test fixture.
        self.assertTrue(
            self.database.is_relative_to(
                self.root
            )
        )
        with closing(
            sqlite3.connect(self.database)
        ) as connection:
            with connection:
                connection.execute(
                    "DELETE FROM pending_actions"
                )
    def create(self, tool):
        action = self.manager.create_pending_action(
            tool_name=tool,
            arguments={
                "synthetic": True,
                "value": "test-only",
            },
            description="Synthetic allowlist action",
        )
        return action.action_id
    def seed(self, tool, status="pending"):
        # Insert a valid record first, then simulate
        # an unexpected stored tool name.
        identifier = self.create("create_file")
        with closing(
            sqlite3.connect(self.database)
        ) as connection:
            with connection:
                cursor = connection.execute(
                    """
                    UPDATE pending_actions
                    SET tool_name = ?,
                        status = ?
                    WHERE action_id = ?
                    """,
                    (
                        tool,
                        status,
                        identifier,
                    ),
                )
                self.assertEqual(
                    cursor.rowcount,
                    1,
                )
        return identifier
    def status(self, identifier):
        return self.manager.get_action_status(
            identifier
        )
    def assert_denied(
        self,
        operation,
        identifier,
        expected,
    ):
        before = self.rows()
        result = operation(
            identifier,
            exclude_recovery=True,
        )
        self.assertEqual(result, expected)
        self.assertEqual(
            self.rows(),
            before,
        )
    def assert_hidden(
        self,
        operation,
    ):
        before = self.rows()
        result = operation(
            exclude_recovery=True
        )
        self.assertEqual(result, [])
        self.assertEqual(
            self.rows(),
            before,
        )
    # ======================================
    # CENTRAL POLICY
    # ======================================
    def test_01_exact_policy(self):
        self.assertEqual(
            set(ALLOWED),
            set(CONFIRMATION_TOOLS),
        )
    def test_02_policy_allows_protected_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.assertTrue(
                    is_generic_permission_tool(
                        tool
                    )
                )
    def test_03_policy_denies_other_tools(self):
        for tool in (
            UNKNOWN,
            DIRECT,
            RECOVERY,
            *ALTERED,
            None,
            b"create_file",
        ):
            with self.subTest(tool=tool):
                self.assertFalse(
                    is_generic_permission_tool(
                        tool
                    )
                )
    # ======================================
    # PENDING LOOKUP
    # ======================================
    def test_04_lookup_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.create(tool)
                result = (
                    self.manager.get_pending_action(
                        identifier,
                        exclude_recovery=True,
                    )
                )
                self.assertIsNotNone(result)
                self.assertEqual(
                    result.tool_name,
                    tool,
                )
    def test_05_lookup_unknown_denied(self):
        identifier = self.seed(UNKNOWN)
        self.assert_denied(
            self.manager.get_pending_action,
            identifier,
            None,
        )
    def test_06_lookup_direct_denied(self):
        identifier = self.seed(DIRECT)
        self.assert_denied(
            self.manager.get_pending_action,
            identifier,
            None,
        )
    def test_07_lookup_recovery_denied(self):
        identifier = self.seed(RECOVERY)
        self.assert_denied(
            self.manager.get_pending_action,
            identifier,
            None,
        )
    def test_08_lookup_altered_names_denied(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(tool)
                self.assert_denied(
                    self.manager.get_pending_action,
                    identifier,
                    None,
                )
    # ======================================
    # ACTION STATUS
    # ======================================
    def test_09_status_all_allowed_tools(self):
        for tool in ALLOWED:
            for status in (
                "pending",
                "executing",
                "interrupted",
            ):
                with self.subTest(
                    tool=tool,
                    status=status,
                ):
                    self.clear_actions()
                    identifier = self.seed(
                        tool,
                        status,
                    )
                    self.assertEqual(
                        self.manager.get_action_status(
                            identifier,
                            exclude_recovery=True,
                        ),
                        status,
                    )
    def test_10_status_unknown_denied(self):
        identifier = self.seed(UNKNOWN)
        self.assert_denied(
            self.manager.get_action_status,
            identifier,
            None,
        )
    def test_11_status_direct_denied(self):
        identifier = self.seed(DIRECT)
        self.assert_denied(
            self.manager.get_action_status,
            identifier,
            None,
        )
    def test_12_status_recovery_denied(self):
        for status in (
            "pending",
            "executing",
            "interrupted",
        ):
            with self.subTest(status=status):
                self.clear_actions()
                identifier = self.seed(
                    RECOVERY,
                    status,
                )
                self.assert_denied(
                    self.manager.get_action_status,
                    identifier,
                    None,
                )
    def test_13_status_altered_names_denied(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(tool)
                self.assert_denied(
                    self.manager.get_action_status,
                    identifier,
                    None,
                )
    # ======================================
    # ATOMIC CLAIM
    # ======================================
    def test_14_claim_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.create(tool)
                action = self.manager.claim_action(
                    identifier,
                    exclude_recovery=True,
                )
                self.assertIsNotNone(action)
                self.assertEqual(
                    action.tool_name,
                    tool,
                )
                self.assertEqual(
                    self.status(identifier),
                    "executing",
                )
    def test_15_claim_unknown_denied(self):
        identifier = self.seed(UNKNOWN)
        self.assert_denied(
            self.manager.claim_action,
            identifier,
            None,
        )
    def test_16_claim_direct_denied(self):
        identifier = self.seed(DIRECT)
        self.assert_denied(
            self.manager.claim_action,
            identifier,
            None,
        )
    def test_17_claim_recovery_denied(self):
        identifier = self.seed(RECOVERY)
        self.assert_denied(
            self.manager.claim_action,
            identifier,
            None,
        )
    def test_18_claim_altered_names_denied(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(tool)
                self.assert_denied(
                    self.manager.claim_action,
                    identifier,
                    None,
                )
    # ======================================
    # ATOMIC CANCELLATION
    # ======================================
    def test_19_cancel_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.create(tool)
                self.assertTrue(
                    self.manager.cancel_action(
                        identifier,
                        exclude_recovery=True,
                    )
                )
                self.assertIsNone(
                    self.status(identifier)
                )
    def test_20_cancel_unknown_denied(self):
        identifier = self.seed(UNKNOWN)
        self.assert_denied(
            self.manager.cancel_action,
            identifier,
            False,
        )
    def test_21_cancel_direct_denied(self):
        identifier = self.seed(DIRECT)
        self.assert_denied(
            self.manager.cancel_action,
            identifier,
            False,
        )
    def test_22_cancel_recovery_denied(self):
        identifier = self.seed(RECOVERY)
        self.assert_denied(
            self.manager.cancel_action,
            identifier,
            False,
        )
    def test_23_cancel_altered_names_denied(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(tool)
                self.assert_denied(
                    self.manager.cancel_action,
                    identifier,
                    False,
                )
    # ======================================
    # INTERRUPTED ACTION DISCARD
    # ======================================
    def test_24_discard_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(
                    tool,
                    "interrupted",
                )
                self.assertTrue(
                    self.manager.discard_interrupted_action(
                        identifier,
                        exclude_recovery=True,
                    )
                )
                self.assertIsNone(
                    self.status(identifier)
                )
    def test_25_discard_unknown_denied(self):
        identifier = self.seed(
            UNKNOWN,
            "interrupted",
        )
        self.assert_denied(
            self.manager.discard_interrupted_action,
            identifier,
            False,
        )
    def test_26_discard_direct_denied(self):
        identifier = self.seed(
            DIRECT,
            "interrupted",
        )
        self.assert_denied(
            self.manager.discard_interrupted_action,
            identifier,
            False,
        )
    def test_27_discard_recovery_denied(self):
        identifier = self.seed(
            RECOVERY,
            "interrupted",
        )
        self.assert_denied(
            self.manager.discard_interrupted_action,
            identifier,
            False,
        )
    def test_28_discard_altered_names_denied(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(
                    tool,
                    "interrupted",
                )
                self.assert_denied(
                    self.manager.discard_interrupted_action,
                    identifier,
                    False,
                )
    # ======================================
    # PENDING LIST PRIVACY
    # ======================================
    def test_29_pending_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.create(tool)
                actions = (
                    self.manager.list_pending_actions(
                        exclude_recovery=True
                    )
                )
                self.assertEqual(
                    len(actions),
                    1,
                )
                self.assertEqual(
                    actions[0]["action_id"],
                    identifier,
                )
                self.assertEqual(
                    actions[0]["tool_name"],
                    tool,
                )
    def test_30_pending_unknown_hidden(self):
        self.seed(UNKNOWN)
        self.assert_hidden(
            self.manager.list_pending_actions
        )
    def test_31_pending_direct_hidden(self):
        self.seed(DIRECT)
        self.assert_hidden(
            self.manager.list_pending_actions
        )
    def test_32_pending_recovery_hidden(self):
        self.seed(RECOVERY)
        self.assert_hidden(
            self.manager.list_pending_actions
        )
    def test_33_pending_altered_names_hidden(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                self.seed(tool)
                self.assert_hidden(
                    self.manager.list_pending_actions
                )
    # ======================================
    # INTERRUPTED LIST PRIVACY
    # ======================================
    def test_34_interrupted_all_allowed_tools(self):
        for tool in ALLOWED:
            with self.subTest(tool=tool):
                self.clear_actions()
                identifier = self.seed(
                    tool,
                    "interrupted",
                )
                actions = (
                    self.manager.list_interrupted_actions(
                        exclude_recovery=True
                    )
                )
                self.assertEqual(
                    len(actions),
                    1,
                )
                self.assertEqual(
                    actions[0]["action_id"],
                    identifier,
                )
                self.assertEqual(
                    actions[0]["tool_name"],
                    tool,
                )
    def test_35_interrupted_unknown_hidden(self):
        self.seed(
            UNKNOWN,
            "interrupted",
        )
        self.assert_hidden(
            self.manager.list_interrupted_actions
        )
    def test_36_interrupted_direct_hidden(self):
        self.seed(
            DIRECT,
            "interrupted",
        )
        self.assert_hidden(
            self.manager.list_interrupted_actions
        )
    def test_37_interrupted_recovery_hidden(self):
        self.seed(
            RECOVERY,
            "interrupted",
        )
        self.assert_hidden(
            self.manager.list_interrupted_actions
        )
    def test_38_interrupted_altered_names_hidden(self):
        for tool in ALTERED:
            with self.subTest(tool=tool):
                self.clear_actions()
                self.seed(
                    tool,
                    "interrupted",
                )
                self.assert_hidden(
                    self.manager.list_interrupted_actions
                )
    # ======================================
    # STORAGE TYPES AND INTERNAL ACCESS
    # ======================================
    def test_39_binary_tool_names_denied(self):
        for status in (
            "pending",
            "interrupted",
        ):
            with self.subTest(status=status):
                self.clear_actions()
                identifier = self.seed(
                    b"create_file",
                    status,
                )
                self.assert_denied(
                    self.manager.get_action_status,
                    identifier,
                    None,
                )
                self.assert_denied(
                    self.manager.get_pending_action,
                    identifier,
                    None,
                )
                self.assert_denied(
                    self.manager.claim_action,
                    identifier,
                    None,
                )
                self.assert_denied(
                    self.manager.cancel_action,
                    identifier,
                    False,
                )
                self.assert_denied(
                    self.manager.discard_interrupted_action,
                    identifier,
                    False,
                )
                self.assert_hidden(
                    self.manager.list_pending_actions
                )
                self.assert_hidden(
                    self.manager.list_interrupted_actions
                )
    def test_40_trusted_recovery_access_preserved(self):
        identifier = self.seed(RECOVERY)
        action = self.manager.get_pending_action(
            identifier
        )
        self.assertIsNotNone(action)
        self.assertEqual(
            action.tool_name,
            RECOVERY,
        )
        self.assertEqual(
            self.status(identifier),
            "pending",
        )
        self.assertEqual(
            self.manager.list_pending_actions()[0][
                "action_id"
            ],
            identifier,
        )
        claimed = self.manager.claim_action(
            identifier
        )
        self.assertIsNotNone(claimed)
        self.assertTrue(
            self.manager.mark_action_interrupted(
                identifier
            )
        )
        self.assertEqual(
            self.manager.list_interrupted_actions()[0][
                "action_id"
            ],
            identifier,
        )
        self.assertTrue(
            self.manager.discard_interrupted_action(
                identifier
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
        identifier = self.seed(RECOVERY)
        self.assertTrue(
            self.manager.cancel_action(
                identifier
            )
        )
        self.assertIsNone(
            self.status(identifier)
        )
if __name__ == "__main__":
    unittest.main()
