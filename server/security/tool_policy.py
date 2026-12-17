"""Explicit security policy for model-visible tools.
Unknown tools are denied by default.
Internal recovery operations are not model-visible.
This module does not execute tools, grant permissions,
access databases, or perform network requests.
"""
TOOL_POLICY_VERSION = 1
DIRECT = "direct"
CONFIRMATION_REQUIRED = "confirmation_required"
DENIED = "denied"
DIRECT_TOOLS = frozenset({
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
CONFIRMATION_TOOLS = frozenset({
    "memory_delete",
    "create_file",
    "edit_file",
    "create_directory",
    "move_path",
    "delete_path",
    "restore_path",
    "restore_original_path",
})
ALLOWED_TOOLS = (
    DIRECT_TOOLS | CONFIRMATION_TOOLS
)
RESERVED_INTERNAL_TOOLS = frozenset({
    "execute_recovery_plan",
})
def is_allowed_tool(value: object) -> bool:
    """Accept only exact registered tool names."""
    return (
        type(value) is str
        and value in ALLOWED_TOOLS
    )
def is_reserved_internal_tool(value: object) -> bool:
    """Identify explicitly reserved internal operations."""
    return (
        type(value) is str
        and value in RESERVED_INTERNAL_TOOLS
    )
def classify_tool(value: object) -> str:
    """Classify a tool without granting execution rights."""
    if type(value) is not str:
        return DENIED
    if value in CONFIRMATION_TOOLS:
        return CONFIRMATION_REQUIRED
    if value in DIRECT_TOOLS:
        return DIRECT
    return DENIED
def requires_tool_confirmation(value: object) -> bool:
    """Unknown tools are not implicitly authorized."""
    return (
        classify_tool(value)
        != DIRECT
    )
def is_generic_permission_tool(value: object) -> bool:
    """Only known confirmation tools belong to generic permissions."""
    return (
        type(value) is str
        and value in CONFIRMATION_TOOLS
    )
def is_valid_tool_arguments(value: object) -> bool:
    """Require a dictionary with exact string keys.
    Tool-specific argument validation remains the
    responsibility of the dispatch and tool layers.
    """
    return (
        type(value) is dict
        and all(
            type(key) is str
            for key in value
        )
    )
def validate_tool_registry(definitions: object) -> bool:
    """Verify an exact, duplicate-free model tool registry."""
    if type(definitions) not in (list, tuple):
        return False
    if len(definitions) != len(ALLOWED_TOOLS):
        return False
    names = set()
    for definition in definitions:
        if type(definition) is not dict:
            return False
        if definition.get("type") != "function":
            return False
        name = definition.get("name")
        if not is_allowed_tool(name):
            return False
        if name in names:
            return False
        names.add(name)
    return names == ALLOWED_TOOLS
