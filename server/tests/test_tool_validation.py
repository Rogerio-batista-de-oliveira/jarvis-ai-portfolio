"""Permanent security tests for strict tool argument validation."""
import ast
import json
import unittest
from copy import deepcopy
from pathlib import Path
from security.tool_validation import (
    ToolArgumentValidator,
    ToolValidationError,
    TOOL_VALIDATION_VERSION,
    MAX_ARGUMENT_BYTES,
    MAX_ARGUMENT_FIELDS,
)
def load_actual_definitions():
    root = Path(__file__).resolve().parents[1]
    definitions = []
    for relative in (
        "tools/tool_definitions.py",
        "system_tools/tool_definitions.py",
    ):
        tree = ast.parse(
            (root / relative).read_text(
                encoding="utf-8-sig"
            )
        )
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            entries = {
                key.value: value
                for key, value in zip(
                    node.keys,
                    node.values,
                )
                if isinstance(key, ast.Constant)
                and type(key.value) is str
            }
            kind = entries.get("type")
            if (
                isinstance(kind, ast.Constant)
                and kind.value == "function"
            ):
                definitions.append(
                    ast.literal_eval(node)
                )
    return definitions
class ToolValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.definitions = load_actual_definitions()
        assert len(cls.definitions) == 17
    def setUp(self):
        self.registry = deepcopy(
            self.definitions
        )
        self.validator = ToolArgumentValidator(
            self.registry
        )
    def schema(self, tool):
        for definition in self.registry:
            if definition["name"] == tool:
                return definition["parameters"]
        self.fail("Synthetic schema not found")
    def rejected(self, operation, reason=None):
        with self.assertRaises(
            ToolValidationError
        ) as captured:
            operation()
        if reason is not None:
            self.assertEqual(
                str(captured.exception),
                reason,
            )
    def memory_update(self, category=None):
        return {
            "memory_id": 1,
            "content": "Synthetic test",
            "category": category,
        }
    def file_arguments(self, content="Synthetic test"):
        return {
            "path": "synthetic.txt",
            "content": content,
        }
    # ======================================
    # SCHEMA SECURITY: 8 TESTS
    # ======================================
    def test_01_actual_registry_compatibility(self):
        self.assertEqual(
            TOOL_VALIDATION_VERSION,
            2,
        )
        self.assertEqual(
            len(self.registry),
            17,
        )
        fields = sum(
            len(item["parameters"]["properties"])
            for item in self.registry
        )
        self.assertEqual(fields, 25)
        self.assertEqual(
            self.validator.parse(
                "system_info",
                "{}",
            ),
            {},
        )
    def test_02_incomplete_registry_denied(self):
        self.rejected(
            lambda: ToolArgumentValidator(
                self.registry[:-1]
            ),
            "invalid_tool_registry",
        )
    def test_03_duplicate_registry_denied(self):
        self.registry[-1] = deepcopy(
            self.registry[0]
        )
        self.rejected(
            lambda: ToolArgumentValidator(
                self.registry
            ),
            "invalid_tool_registry",
        )
    def test_04_permissive_schema_denied(self):
        self.schema("create_file")[
            "additionalProperties"
        ] = True
        self.rejected(
            lambda: ToolArgumentValidator(
                self.registry
            ),
            "additional_properties_not_disabled",
        )
    def test_05_unsupported_parameter_constraint(self):
        self.schema("create_file")[
            "unsupported"
        ] = True
        self.rejected(
            lambda: ToolArgumentValidator(
                self.registry
            ),
            "unsupported_parameter_schema",
        )
    def test_06_unsupported_property_constraint(self):
        self.schema("create_file")[
            "properties"
        ]["path"]["pattern"] = ".*"
        self.rejected(
            lambda: ToolArgumentValidator(
                self.registry
            ),
            "unsupported_schema_constraint",
        )
    def test_07_unsupported_schema_types(self):
        for value in (
            "array",
            "object",
            "null",
            ["integer", "null"],
            ["string", "integer"],
            ["string", "null", "boolean"],
            ["string", "string"],
            ["null", "null"],
            [],
            True,
        ):
            with self.subTest(value=value):
                self.schema("memory_update")[
                    "properties"
                ]["category"]["type"] = value
                self.rejected(
                    lambda: ToolArgumentValidator(
                        self.registry
                    ),
                    "unsupported_schema_type",
                )
    def test_08_schema_snapshot_isolation(self):
        self.schema("memory_update")[
            "properties"
        ]["category"]["type"] = "integer"
        self.assertEqual(
            self.validator.validate(
                "memory_update",
                self.memory_update(),
            ),
            self.memory_update(),
        )
    # ======================================
    # TOOL ALLOWLIST: 5 TESTS
    # ======================================
    def test_09_direct_tool_allowed(self):
        arguments = {
            "path": "synthetic.txt"
        }
        self.assertEqual(
            self.validator.validate(
                "path_exists",
                arguments,
            ),
            arguments,
        )
    def test_10_protected_tool_arguments_allowed(self):
        arguments = self.file_arguments()
        self.assertEqual(
            self.validator.validate(
                "create_file",
                arguments,
            ),
            arguments,
        )
    def test_11_reserved_recovery_tool_denied(self):
        for method in (
            self.validator.parse,
            self.validator.validate,
        ):
            with self.subTest(method=method.__name__):
                self.rejected(
                    lambda: method(
                        "execute_recovery_plan",
                        {},
                    ),
                    "tool_not_allowed",
                )
    def test_12_unknown_and_modified_names_denied(self):
        for name in (
            "unknown_tool",
            "CREATE_FILE",
            "create_file ",
            " create_file",
            "create_file\n",
            "",
        ):
            with self.subTest(name=name):
                self.rejected(
                    lambda: self.validator.parse(
                        name,
                        "{}",
                    ),
                    "tool_not_allowed",
                )
    def test_13_invalid_tool_name_types_denied(self):
        class StringSubclass(str):
            pass
        for name in (
            None,
            True,
            1,
            [],
            {},
            b"create_file",
            StringSubclass("create_file"),
        ):
            with self.subTest(value=repr(name)):
                self.rejected(
                    lambda: self.validator.validate(
                        name,
                        {},
                    ),
                    "tool_not_allowed",
                )
    # ======================================
    # ARGUMENT TYPES: 8 TESTS
    # ======================================
    def test_14_nullable_category_accepts_null(self):
        arguments = self.memory_update()
        self.assertEqual(
            self.validator.parse(
                "memory_update",
                json.dumps(arguments),
            ),
            arguments,
        )
    def test_15_nullable_category_accepts_string(self):
        arguments = self.memory_update(
            "project"
        )
        self.assertEqual(
            self.validator.validate(
                "memory_update",
                arguments,
            ),
            arguments,
        )
    def test_16_nullable_category_rejects_other_types(self):
        for value in (
            123,
            True,
            False,
            1.5,
            [],
            {},
        ):
            with self.subTest(value=value):
                self.rejected(
                    lambda: self.validator.validate(
                        "memory_update",
                        self.memory_update(value),
                    ),
                    "invalid_argument_type",
                )
    def test_17_nullable_category_remains_required(self):
        arguments = self.memory_update()
        del arguments["category"]
        self.rejected(
            lambda: self.validator.validate(
                "memory_update",
                arguments,
            ),
            "missing_required_argument",
        )
    def test_18_non_nullable_fields_reject_null(self):
        cases = (
            (
                "memory_save",
                {
                    "content": "Synthetic",
                    "category": None,
                },
            ),
            (
                "memory_update",
                {
                    "memory_id": 1,
                    "content": None,
                    "category": None,
                },
            ),
            (
                "create_file",
                {
                    "path": None,
                    "content": "Synthetic",
                },
            ),
        )
        for tool, arguments in cases:
            with self.subTest(tool=tool):
                self.rejected(
                    lambda: self.validator.validate(
                        tool,
                        arguments,
                    ),
                    "invalid_argument_type",
                )
    def test_19_missing_required_file_arguments(self):
        for arguments in (
            {},
            {"path": "synthetic.txt"},
            {"content": "Synthetic"},
        ):
            with self.subTest(arguments=arguments):
                self.rejected(
                    lambda: self.validator.validate(
                        "create_file",
                        arguments,
                    ),
                    "missing_required_argument",
                )
    def test_20_unknown_arguments_denied(self):
        arguments = self.file_arguments()
        arguments["unexpected"] = True
        self.rejected(
            lambda: self.validator.validate(
                "create_file",
                arguments,
            ),
            "unknown_argument",
        )
        self.rejected(
            lambda: self.validator.validate(
                "system_info",
                {"unexpected": True},
            ),
            "unknown_argument",
        )
    def test_21_invalid_argument_objects_denied(self):
        class DictSubclass(dict):
            pass
        for arguments in (
            None,
            [],
            True,
            1,
            "{}",
            {1: "invalid"},
            DictSubclass(
                self.file_arguments()
            ),
        ):
            with self.subTest(value=repr(arguments)):
                self.rejected(
                    lambda: self.validator.validate(
                        "create_file",
                        arguments,
                    ),
                    "invalid_argument_object",
                )
    # ======================================
    # JSON SECURITY: 7 TESTS
    # ======================================
    def test_22_valid_json_round_trip(self):
        arguments = self.file_arguments()
        self.assertEqual(
            self.validator.parse(
                "create_file",
                json.dumps(arguments),
            ),
            arguments,
        )
    def test_23_malformed_json_denied(self):
        for raw in (
            "",
            "{",
            '{"path":}',
            '{"path":"a",}',
            "{} {}",
            '{"path":"a"} trailing',
        ):
            with self.subTest(raw=raw):
                self.rejected(
                    lambda: self.validator.parse(
                        "create_file",
                        raw,
                    ),
                    "invalid_argument_json",
                )
    def test_24_non_object_json_denied(self):
        for raw in (
            "[]",
            "null",
            "true",
            "42",
            '"text"',
        ):
            with self.subTest(raw=raw):
                self.rejected(
                    lambda: self.validator.parse(
                        "create_file",
                        raw,
                    ),
                    "invalid_argument_object",
                )
    def test_25_duplicate_json_keys_denied(self):
        self.rejected(
            lambda: self.validator.parse(
                "create_file",
                '{"path":"a","path":"b","content":"test"}',
            ),
            "duplicate_argument_key",
        )
    def test_26_nonstandard_json_constants_denied(self):
        for constant in (
            "NaN",
            "Infinity",
            "-Infinity",
        ):
            raw = (
                '{"path":"a","content":'
                + constant
                + "}"
            )
            with self.subTest(constant=constant):
                self.rejected(
                    lambda: self.validator.parse(
                        "create_file",
                        raw,
                    ),
                    "invalid_json_constant",
                )
    def test_27_invalid_raw_json_input_types(self):
        class StringSubclass(str):
            pass
        for raw in (
            None,
            b"{}",
            {},
            [],
            True,
            StringSubclass("{}"),
        ):
            with self.subTest(value=repr(raw)):
                self.rejected(
                    lambda: self.validator.parse(
                        "system_info",
                        raw,
                    ),
                    "invalid_json_input",
                )
    def test_28_excessive_json_nesting_denied(self):
        raw = (
            "[" * 10000
            + "0"
            + "]" * 10000
        )
        self.rejected(
            lambda: self.validator.parse(
                "system_info",
                raw,
            ),
            "invalid_argument_json",
        )
    # ======================================
    # NUMERIC SECURITY: 5 TESTS
    # ======================================
    def test_29_directory_limit_boundaries(self):
        for limit in (1, 100, 200):
            arguments = {
                "path": "synthetic",
                "limit": limit,
            }
            with self.subTest(limit=limit):
                self.assertEqual(
                    self.validator.validate(
                        "list_directory",
                        arguments,
                    ),
                    arguments,
                )
    def test_30_directory_limit_out_of_range(self):
        for limit, reason in (
            (0, "argument_below_minimum"),
            (-1, "argument_below_minimum"),
            (201, "argument_above_maximum"),
        ):
            with self.subTest(limit=limit):
                self.rejected(
                    lambda: self.validator.validate(
                        "list_directory",
                        {
                            "path": "synthetic",
                            "limit": limit,
                        },
                    ),
                    reason,
                )
    def test_31_integer_type_is_strict(self):
        for limit in (
            True,
            False,
            1.0,
            1.5,
            "10",
            None,
            [],
        ):
            with self.subTest(limit=limit):
                self.rejected(
                    lambda: self.validator.validate(
                        "list_directory",
                        {
                            "path": "synthetic",
                            "limit": limit,
                        },
                    ),
                    "invalid_argument_type",
                )
    def test_32_optional_limits_are_not_inserted(self):
        self.assertEqual(
            self.validator.validate(
                "list_directory",
                {"path": "synthetic"},
            ),
            {"path": "synthetic"},
        )
        self.assertEqual(
            self.validator.parse(
                "list_quarantine",
                "{}",
            ),
            {},
        )
    def test_33_nonfinite_numbers_denied(self):
        self.schema("list_directory")[
            "properties"
        ]["limit"]["type"] = "number"
        validator = ToolArgumentValidator(
            self.registry
        )
        for value in (
            float("nan"),
            float("inf"),
            float("-inf"),
        ):
            with self.subTest(value=value):
                self.rejected(
                    lambda: validator.validate(
                        "list_directory",
                        {
                            "path": "synthetic",
                            "limit": value,
                        },
                    ),
                    "invalid_numeric_value",
                )
        self.rejected(
            lambda: validator.parse(
                "list_directory",
                '{"path":"synthetic","limit":1e999}',
            ),
            "invalid_numeric_value",
        )
    # ======================================
    # ENCODING AND SIZE: 7 TESTS
    # ======================================
    def test_34_valid_unicode_preserved(self):
        content = (
            "Portugu\u00eas "
            "Espa\u00f1ol "
            "\u6d4b\u8bd5 "
            "\U0001f600"
        )
        arguments = self.file_arguments(
            content
        )
        raw = json.dumps(
            arguments,
            ensure_ascii=False,
        )
        self.assertEqual(
            self.validator.parse(
                "create_file",
                raw,
            ),
            arguments,
        )
    def test_35_unpaired_unicode_surrogate_denied(self):
        self.rejected(
            lambda: self.validator.parse(
                "create_file",
                r'{"path":"\ud800","content":"test"}',
            ),
            "invalid_argument_encoding",
        )
        self.rejected(
            lambda: self.validator.validate(
                "create_file",
                self.file_arguments("\udfff"),
            ),
            "invalid_argument_encoding",
        )
    def test_36_oversized_raw_json_denied(self):
        self.rejected(
            lambda: self.validator.parse(
                "system_info",
                " " * (MAX_ARGUMENT_BYTES + 1),
            ),
            "arguments_too_large",
        )
    def test_37_oversized_direct_string_denied(self):
        arguments = self.file_arguments(
            "x" * (MAX_ARGUMENT_BYTES + 1)
        )
        self.rejected(
            lambda: self.validator.validate(
                "create_file",
                arguments,
            ),
            "arguments_too_large",
        )
    def test_38_multibyte_utf8_limit_enforced(self):
        arguments = self.file_arguments(
            "\u00e9" * 600000
        )
        self.rejected(
            lambda: self.validator.validate(
                "create_file",
                arguments,
            ),
            "arguments_too_large",
        )
        self.rejected(
            lambda: self.validator.parse(
                "create_file",
                json.dumps(
                    arguments,
                    ensure_ascii=False,
                ),
            ),
            "arguments_too_large",
        )
    def test_39_excessive_argument_fields_denied(self):
        arguments = {
            "field_" + str(index): "synthetic"
            for index in range(
                MAX_ARGUMENT_FIELDS + 1
            )
        }
        self.rejected(
            lambda: self.validator.validate(
                "system_info",
                arguments,
            ),
            "too_many_arguments",
        )
    def test_40_serialized_size_boundary(self):
        arguments = self.file_arguments("")
        overhead = len(
            json.dumps(
                arguments,
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        arguments["content"] = (
            "x" * (
                MAX_ARGUMENT_BYTES - overhead
            )
        )
        self.assertEqual(
            self.validator.validate(
                "create_file",
                arguments,
            ),
            arguments,
        )
        arguments["content"] += "x"
        self.rejected(
            lambda: self.validator.validate(
                "create_file",
                arguments,
            ),
            "arguments_too_large",
        )
if __name__ == "__main__":
    unittest.main()
