"""Permanent regression tests for Tool Security Policy V1."""
import ast
import unittest
from pathlib import Path
from security import tool_policy as policy
EXPECTED_DIRECT = frozenset({
    "memory_save",
    "memory_search",
    "memory_update",
    "system_info",
    "path_exists",
    "list_directory",
    "list_quarantine",
    "quarantine_info",
    "preview_restore_original",
})
EXPECTED_CONFIRMATION = frozenset({
    "memory_delete",
    "create_file",
    "edit_file",
    "create_directory",
    "move_path",
    "delete_path",
    "restore_path",
    "restore_original_path",
})
EXPECTED_ALLOWED = (
    EXPECTED_DIRECT | EXPECTED_CONFIRMATION
)
class StringSubclass(str):
    pass
class DictSubclass(dict):
    pass
class ListSubclass(list):
    pass
class ToolPolicyTests(unittest.TestCase):
    def registry(self):
        return [
            {
                "type": "function",
                "name": name,
            }
            for name in sorted(EXPECTED_ALLOWED)
        ]
    def assert_denied(self, value):
        self.assertIs(
            policy.is_allowed_tool(value),
            False,
        )
        self.assertEqual(
            policy.classify_tool(value),
            policy.DENIED,
        )
        self.assertIs(
            policy.requires_tool_confirmation(value),
            True,
        )
        self.assertIs(
            policy.is_generic_permission_tool(value),
            False,
        )
    # ======================================
    # CONSTANTS AND ALLOWLISTS: 6 TESTS
    # ======================================
    def test_01_policy_version(self):
        self.assertIs(
            type(policy.TOOL_POLICY_VERSION),
            int,
        )
        self.assertEqual(
            policy.TOOL_POLICY_VERSION,
            1,
        )
        self.assertEqual(
            policy.DIRECT,
            "direct",
        )
        self.assertEqual(
            policy.CONFIRMATION_REQUIRED,
            "confirmation_required",
        )
        self.assertEqual(
            policy.DENIED,
            "denied",
        )
    def test_02_exact_direct_tools(self):
        self.assertEqual(
            policy.DIRECT_TOOLS,
            EXPECTED_DIRECT,
        )
        self.assertEqual(
            len(policy.DIRECT_TOOLS),
            9,
        )
    def test_03_exact_confirmation_tools(self):
        self.assertEqual(
            policy.CONFIRMATION_TOOLS,
            EXPECTED_CONFIRMATION,
        )
        self.assertEqual(
            len(policy.CONFIRMATION_TOOLS),
            8,
        )
    def test_04_exact_allowed_union(self):
        self.assertEqual(
            policy.ALLOWED_TOOLS,
            EXPECTED_ALLOWED,
        )
        self.assertEqual(
            len(policy.ALLOWED_TOOLS),
            17,
        )
    def test_05_categories_are_disjoint(self):
        self.assertFalse(
            policy.DIRECT_TOOLS
            & policy.CONFIRMATION_TOOLS
        )
        self.assertFalse(
            policy.ALLOWED_TOOLS
            & policy.RESERVED_INTERNAL_TOOLS
        )
    def test_06_policy_sets_are_immutable(self):
        for value in (
            policy.DIRECT_TOOLS,
            policy.CONFIRMATION_TOOLS,
            policy.ALLOWED_TOOLS,
            policy.RESERVED_INTERNAL_TOOLS,
        ):
            with self.subTest(value=value):
                self.assertIs(
                    type(value),
                    frozenset,
                )
                with self.assertRaises(
                    AttributeError
                ):
                    value.add("unknown_tool")
    # ======================================
    # CLASSIFICATION: 12 TESTS
    # ======================================
    def test_07_all_direct_tools_allowed(self):
        for name in EXPECTED_DIRECT:
            with self.subTest(name=name):
                self.assertIs(
                    policy.is_allowed_tool(name),
                    True,
                )
                self.assertEqual(
                    policy.classify_tool(name),
                    policy.DIRECT,
                )
    def test_08_all_confirmation_tools_allowed(self):
        for name in EXPECTED_CONFIRMATION:
            with self.subTest(name=name):
                self.assertIs(
                    policy.is_allowed_tool(name),
                    True,
                )
                self.assertEqual(
                    policy.classify_tool(name),
                    policy.CONFIRMATION_REQUIRED,
                )
    def test_09_direct_tools_do_not_require_confirmation(self):
        for name in EXPECTED_DIRECT:
            with self.subTest(name=name):
                self.assertIs(
                    policy.requires_tool_confirmation(name),
                    False,
                )
    def test_10_protected_tools_require_confirmation(self):
        for name in EXPECTED_CONFIRMATION:
            with self.subTest(name=name):
                self.assertIs(
                    policy.requires_tool_confirmation(name),
                    True,
                )
    def test_11_generic_permission_tools(self):
        for name in EXPECTED_CONFIRMATION:
            with self.subTest(name=name):
                self.assertIs(
                    policy.is_generic_permission_tool(name),
                    True,
                )
    def test_12_direct_tools_not_generic_permissions(self):
        for name in EXPECTED_DIRECT:
            with self.subTest(name=name):
                self.assertIs(
                    policy.is_generic_permission_tool(name),
                    False,
                )
    def test_13_unknown_tools_denied(self):
        for name in (
            "unknown_tool",
            "run_command",
            "execute_python",
            "shell",
            "admin",
            "delete_all",
        ):
            with self.subTest(name=name):
                self.assert_denied(name)
    def test_14_empty_names_denied(self):
        for name in ("", " ", "\t", "\n"):
            with self.subTest(name=name):
                self.assert_denied(name)
    def test_15_case_variants_denied(self):
        for name in EXPECTED_ALLOWED:
            with self.subTest(name=name):
                self.assert_denied(name.upper())
                self.assert_denied(name.title())
    def test_16_whitespace_and_control_characters_denied(self):
        for name in EXPECTED_ALLOWED:
            for invalid in (
                " " + name,
                name + " ",
                name + "\n",
                name + "\x00",
                "\t" + name,
            ):
                with self.subTest(value=invalid):
                    self.assert_denied(invalid)
    def test_17_non_string_names_denied(self):
        for value in (
            None,
            True,
            False,
            0,
            1,
            1.5,
            [],
            {},
            (),
            set(),
            b"create_file",
            object(),
        ):
            with self.subTest(value=value):
                self.assert_denied(value)
    def test_18_aliases_and_string_subclasses_denied(self):
        for value in (
            "security.create_file",
            "system_tools.create_file",
            "create-file",
            "create/file",
            "create_file\u200b",
            StringSubclass("create_file"),
        ):
            with self.subTest(value=value):
                self.assert_denied(value)
    # ======================================
    # RESERVED OPERATIONS: 4 TESTS
    # ======================================
    def test_19_exact_reserved_registry(self):
        self.assertEqual(
            policy.RESERVED_INTERNAL_TOOLS,
            frozenset({"execute_recovery_plan"}),
        )
    def test_20_recovery_execution_denied(self):
        name = "execute_recovery_plan"
        self.assertIs(
            policy.is_reserved_internal_tool(name),
            True,
        )
        self.assert_denied(name)
    def test_21_public_tools_not_reserved(self):
        for name in EXPECTED_ALLOWED:
            with self.subTest(name=name):
                self.assertIs(
                    policy.is_reserved_internal_tool(name),
                    False,
                )
    def test_22_reserved_aliases_denied(self):
        for value in (
            "EXECUTE_RECOVERY_PLAN",
            "execute_recovery_plan ",
            "recovery.execute_recovery_plan",
            StringSubclass("execute_recovery_plan"),
            None,
            [],
        ):
            with self.subTest(value=value):
                self.assertIs(
                    policy.is_reserved_internal_tool(value),
                    False,
                )
                self.assert_denied(value)
    # ======================================
    # ARGUMENT VALIDATION: 8 TESTS
    # ======================================
    def test_23_empty_dictionary_valid(self):
        self.assertIs(
            policy.is_valid_tool_arguments({}),
            True,
        )
    def test_24_string_key_dictionary_valid(self):
        self.assertIs(
            policy.is_valid_tool_arguments(
                {
                    "path": "synthetic.txt",
                    "content": "synthetic content",
                }
            ),
            True,
        )
    def test_25_non_dictionary_arguments_denied(self):
        for value in (
            None,
            True,
            False,
            123,
            1.5,
            [],
            (),
            set(),
            "arguments",
            b"arguments",
        ):
            with self.subTest(value=value):
                self.assertIs(
                    policy.is_valid_tool_arguments(value),
                    False,
                )
    def test_26_integer_keys_denied(self):
        self.assertIs(
            policy.is_valid_tool_arguments(
                {1: "synthetic"}
            ),
            False,
        )
    def test_27_mixed_key_types_denied(self):
        self.assertIs(
            policy.is_valid_tool_arguments(
                {
                    "path": "synthetic.txt",
                    None: "invalid",
                }
            ),
            False,
        )
    def test_28_string_subclass_keys_denied(self):
        self.assertIs(
            policy.is_valid_tool_arguments(
                {
                    StringSubclass("path"):
                    "synthetic.txt",
                }
            ),
            False,
        )
    def test_29_dictionary_subclasses_denied(self):
        self.assertIs(
            policy.is_valid_tool_arguments(
                DictSubclass(path="synthetic.txt")
            ),
            False,
        )
    def test_30_container_validation_does_not_mutate(self):
        arguments = {
            "path": "synthetic.txt",
            "content": "test only",
        }
        original = arguments.copy()
        self.assertIs(
            policy.is_valid_tool_arguments(arguments),
            True,
        )
        self.assertEqual(
            arguments,
            original,
        )
    # ======================================
    # REGISTRY VALIDATION: 10 TESTS
    # ======================================
    def test_31_complete_registry_valid(self):
        registry = self.registry()
        self.assertIs(
            policy.validate_tool_registry(registry),
            True,
        )
        self.assertIs(
            policy.validate_tool_registry(
                list(reversed(registry))
            ),
            True,
        )
    def test_32_tuple_registry_valid(self):
        self.assertIs(
            policy.validate_tool_registry(
                tuple(self.registry())
            ),
            True,
        )
    def test_33_missing_tools_denied(self):
        registry = self.registry()
        for index in range(len(registry)):
            with self.subTest(index=index):
                incomplete = (
                    registry[:index]
                    + registry[index + 1:]
                )
                self.assertIs(
                    policy.validate_tool_registry(
                        incomplete
                    ),
                    False,
                )
    def test_34_extra_tools_denied(self):
        registry = self.registry()
        self.assertIs(
            policy.validate_tool_registry(
                registry + [
                    {
                        "type": "function",
                        "name": "unknown_tool",
                    }
                ]
            ),
            False,
        )
    def test_35_duplicate_tools_denied(self):
        registry = self.registry()
        duplicated = (
            registry[:-1] + [registry[0].copy()]
        )
        self.assertEqual(
            len(duplicated),
            17,
        )
        self.assertIs(
            policy.validate_tool_registry(duplicated),
            False,
        )
    def test_36_reserved_registry_entry_denied(self):
        registry = self.registry()
        registry[-1] = {
            "type": "function",
            "name": "execute_recovery_plan",
        }
        self.assertIs(
            policy.validate_tool_registry(registry),
            False,
        )
    def test_37_unknown_registry_entry_denied(self):
        registry = self.registry()
        registry[-1] = {
            "type": "function",
            "name": "unknown_tool",
        }
        self.assertIs(
            policy.validate_tool_registry(registry),
            False,
        )
    def test_38_invalid_registry_entry_types_denied(self):
        for value in (
            None,
            "create_file",
            [],
            {},
            {
                "type": "internal",
                "name": "system_info",
            },
            {
                "type": "function",
            },
            {
                "name": "system_info",
            },
            {
                "type": "function",
                "name": [],
            },
            DictSubclass(
                type="function",
                name="system_info",
            ),
        ):
            with self.subTest(value=value):
                registry = self.registry()
                registry[-1] = value
                self.assertIs(
                    policy.validate_tool_registry(
                        registry
                    ),
                    False,
                )
    def test_39_invalid_registry_containers_denied(self):
        for value in (
            None,
            True,
            {},
            "",
            [],
            (),
            set(),
            ListSubclass(self.registry()),
            iter(self.registry()),
        ):
            with self.subTest(value=value):
                self.assertIs(
                    policy.validate_tool_registry(value),
                    False,
                )
    def test_40_actual_tool_definitions_match_policy(self):
        server = Path(__file__).resolve().parents[1]
        definitions = []
        for path in (
            server / "tools/tool_definitions.py",
            server / "system_tools/tool_definitions.py",
        ):
            tree = ast.parse(
                path.read_text(
                    encoding="utf-8-sig"
                )
            )
            for node in ast.walk(tree):
                if not isinstance(node, ast.Dict):
                    continue
                fields = {
                    key.value: value
                    for key, value in zip(
                        node.keys,
                        node.values,
                    )
                    if isinstance(
                        key,
                        ast.Constant,
                    )
                    and type(key.value) is str
                }
                if "name" not in fields:
                    continue
                name = fields["name"]
                if not isinstance(
                    name,
                    ast.Constant,
                ):
                    continue
                if type(name.value) is not str:
                    continue
                self.assertIn("type", fields)
                self.assertIsInstance(
                    fields["type"],
                    ast.Constant,
                )
                definitions.append({
                    "name": name.value,
                    "type": fields["type"].value,
                })
        self.assertEqual(
            len(definitions),
            17,
        )
        self.assertIs(
            policy.validate_tool_registry(
                definitions
            ),
            True,
        )
if __name__ == "__main__":
    unittest.main()
