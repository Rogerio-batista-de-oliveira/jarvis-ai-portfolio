"""Strict validation of model-requested tool arguments."""
import json
import math
from copy import deepcopy
from security.tool_policy import (
    is_allowed_tool,
    is_valid_tool_arguments,
    validate_tool_registry,
)
TOOL_VALIDATION_VERSION = 2
MAX_ARGUMENT_BYTES = 1048576
MAX_ARGUMENT_FIELDS = 32
SUPPORTED_SCALAR_TYPES = (
    "string",
    "integer",
    "number",
    "boolean",
)
class ToolValidationError(ValueError):
    """A rejected tool request."""
def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ToolValidationError(
                "duplicate_argument_key"
            )
        result[key] = value
    return result
def _reject_constant(value):
    raise ToolValidationError(
        "invalid_json_constant"
    )
def _normalize_schema_type(expected_type):
    if type(expected_type) is str:
        if expected_type in SUPPORTED_SCALAR_TYPES:
            return expected_type, False
    elif type(expected_type) is list:
        if (
            len(expected_type) == 2
            and all(
                type(item) is str
                for item in expected_type
            )
            and set(expected_type) == {
                "string",
                "null",
            }
        ):
            return "string", True
    raise ToolValidationError(
        "unsupported_schema_type"
    )
def _validate_scalar(value, expected_type):
    if expected_type == "string":
        if type(value) is not str:
            raise ToolValidationError(
                "invalid_argument_type"
            )
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ToolValidationError(
                "invalid_argument_encoding"
            ) from None
    elif expected_type == "integer":
        if type(value) is not int:
            raise ToolValidationError(
                "invalid_argument_type"
            )
    elif expected_type == "number":
        if type(value) not in (int, float):
            raise ToolValidationError(
                "invalid_argument_type"
            )
        if type(value) is float:
            if not math.isfinite(value):
                raise ToolValidationError(
                    "invalid_numeric_value"
                )
    elif expected_type == "boolean":
        if type(value) is not bool:
            raise ToolValidationError(
                "invalid_argument_type"
            )
    else:
        raise ToolValidationError(
            "unsupported_schema_type"
        )
def _validate_typed_value(value, schema):
    expected_type, nullable = (
        _normalize_schema_type(
            schema["type"]
        )
    )
    if value is None:
        if not nullable:
            raise ToolValidationError(
                "invalid_argument_type"
            )
        return
    _validate_scalar(
        value,
        expected_type,
    )
def _validate_value(value, schema):
    _validate_typed_value(
        value,
        schema,
    )
    if "enum" in schema:
        if not any(
            type(value) is type(candidate)
            and value == candidate
            for candidate in schema["enum"]
        ):
            raise ToolValidationError(
                "argument_not_in_enum"
            )
    if value is None:
        return
    if "minimum" in schema:
        if value < schema["minimum"]:
            raise ToolValidationError(
                "argument_below_minimum"
            )
    if "maximum" in schema:
        if value > schema["maximum"]:
            raise ToolValidationError(
                "argument_above_maximum"
            )
    if "minLength" in schema:
        if len(value) < schema["minLength"]:
            raise ToolValidationError(
                "argument_too_short"
            )
    if "maxLength" in schema:
        if len(value) > schema["maxLength"]:
            raise ToolValidationError(
                "argument_too_long"
            )
def _validate_property_schema(schema):
    if type(schema) is not dict:
        raise ToolValidationError(
            "invalid_property_schema"
        )
    supported = {
        "type",
        "description",
        "default",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "enum",
    }
    if not set(schema).issubset(supported):
        raise ToolValidationError(
            "unsupported_schema_constraint"
        )
    expected_type, nullable = (
        _normalize_schema_type(
            schema.get("type")
        )
    )
    if "description" in schema:
        if type(schema["description"]) is not str:
            raise ToolValidationError(
                "invalid_schema_description"
            )
    for key in ("minimum", "maximum"):
        if key in schema:
            if expected_type not in (
                "integer",
                "number",
            ):
                raise ToolValidationError(
                    "invalid_numeric_constraint"
                )
            _validate_scalar(
                schema[key],
                "number",
            )
    for key in ("minLength", "maxLength"):
        if key in schema:
            if (
                expected_type != "string"
                or type(schema[key]) is not int
                or schema[key] < 0
            ):
                raise ToolValidationError(
                    "invalid_length_constraint"
                )
    if (
        "minimum" in schema
        and "maximum" in schema
        and schema["minimum"] > schema["maximum"]
    ):
        raise ToolValidationError(
            "invalid_numeric_range"
        )
    if (
        "minLength" in schema
        and "maxLength" in schema
        and schema["minLength"] > schema["maxLength"]
    ):
        raise ToolValidationError(
            "invalid_length_range"
        )
    if "enum" in schema:
        values = schema["enum"]
        if type(values) is not list or not values:
            raise ToolValidationError(
                "invalid_enum_schema"
            )
        for value in values:
            _validate_typed_value(
                value,
                schema,
            )
    if "default" in schema:
        _validate_value(
            schema["default"],
            schema,
        )
def _validate_parameters(parameters):
    if type(parameters) is not dict:
        raise ToolValidationError(
            "invalid_parameter_schema"
        )
    supported = {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "description",
    }
    if not set(parameters).issubset(supported):
        raise ToolValidationError(
            "unsupported_parameter_schema"
        )
    if parameters.get("type") != "object":
        raise ToolValidationError(
            "invalid_parameter_type"
        )
    if "description" in parameters:
        if type(parameters["description"]) is not str:
            raise ToolValidationError(
                "invalid_schema_description"
            )
    properties = parameters.get("properties")
    required = parameters.get("required", [])
    if type(properties) is not dict:
        raise ToolValidationError(
            "invalid_schema_properties"
        )
    if len(properties) > MAX_ARGUMENT_FIELDS:
        raise ToolValidationError(
            "too_many_schema_properties"
        )
    if type(required) is not list:
        raise ToolValidationError(
            "invalid_required_fields"
        )
    if any(type(key) is not str for key in required):
        raise ToolValidationError(
            "invalid_required_fields"
        )
    if len(required) != len(set(required)):
        raise ToolValidationError(
            "duplicate_required_field"
        )
    if not set(required).issubset(properties):
        raise ToolValidationError(
            "unknown_required_field"
        )
    if parameters.get("additionalProperties") is not False:
        raise ToolValidationError(
            "additional_properties_not_disabled"
        )
    for key, schema in properties.items():
        if type(key) is not str or not key:
            raise ToolValidationError(
                "invalid_schema_property_name"
            )
        _validate_property_schema(schema)
class ToolArgumentValidator:
    __slots__ = ("_schemas",)
    def __init__(self, definitions):
        if not validate_tool_registry(definitions):
            raise ToolValidationError(
                "invalid_tool_registry"
            )
        schemas = {}
        for definition in definitions:
            name = definition["name"]
            parameters = deepcopy(
                definition.get("parameters")
            )
            _validate_parameters(parameters)
            schemas[name] = parameters
        self._schemas = schemas
    def validate(self, tool_name, arguments):
        if not is_allowed_tool(tool_name):
            raise ToolValidationError(
                "tool_not_allowed"
            )
        if not is_valid_tool_arguments(arguments):
            raise ToolValidationError(
                "invalid_argument_object"
            )
        if len(arguments) > MAX_ARGUMENT_FIELDS:
            raise ToolValidationError(
                "too_many_arguments"
            )
        arguments = dict(arguments)
        parameters = self._schemas[tool_name]
        properties = parameters["properties"]
        required = parameters.get("required", [])
        if not set(required).issubset(arguments):
            raise ToolValidationError(
                "missing_required_argument"
            )
        if not set(arguments).issubset(properties):
            raise ToolValidationError(
                "unknown_argument"
            )
        for key, value in arguments.items():
            if type(value) is str:
                if len(value) > MAX_ARGUMENT_BYTES:
                    raise ToolValidationError(
                        "arguments_too_large"
                    )
            _validate_value(
                value,
                properties[key],
            )
        try:
            encoded = json.dumps(
                arguments,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (
            TypeError,
            ValueError,
            UnicodeError,
            OverflowError,
        ):
            raise ToolValidationError(
                "invalid_argument_encoding"
            ) from None
        if len(encoded) > MAX_ARGUMENT_BYTES:
            raise ToolValidationError(
                "arguments_too_large"
            )
        return arguments
    def parse(self, tool_name, raw_arguments):
        if not is_allowed_tool(tool_name):
            raise ToolValidationError(
                "tool_not_allowed"
            )
        if type(raw_arguments) is not str:
            raise ToolValidationError(
                "invalid_json_input"
            )
        if len(raw_arguments) > MAX_ARGUMENT_BYTES:
            raise ToolValidationError(
                "arguments_too_large"
            )
        try:
            encoded = raw_arguments.encode("utf-8")
        except UnicodeError:
            raise ToolValidationError(
                "invalid_argument_encoding"
            ) from None
        if len(encoded) > MAX_ARGUMENT_BYTES:
            raise ToolValidationError(
                "arguments_too_large"
            )
        try:
            arguments = json.loads(
                raw_arguments,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except ToolValidationError:
            raise
        except (
            ValueError,
            TypeError,
            RecursionError,
            OverflowError,
        ):
            raise ToolValidationError(
                "invalid_argument_json"
            ) from None
        return self.validate(
            tool_name,
            arguments,
        )
