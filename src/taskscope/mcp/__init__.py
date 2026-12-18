"""Thin MCP JSON-RPC 2.0 and OpenAI tool-call bridge for TaskScope."""

from taskscope.mcp.bridge import (
    McpSafeBridge,
    McpToolSpec,
    UnknownToolError,
    fs_delete_tool,
    fs_patch_json_tool,
    fs_patch_yaml_tool,
    fs_write_tool,
    serve_stdio,
    sqlite_delete_tool,
    sqlite_insert_tool,
    sqlite_update_tool,
    tool_specs_from_manifest,
    translate_tool_calls,
)

__all__ = [
    "McpSafeBridge",
    "McpToolSpec",
    "UnknownToolError",
    "fs_delete_tool",
    "fs_patch_json_tool",
    "fs_patch_yaml_tool",
    "fs_write_tool",
    "serve_stdio",
    "sqlite_delete_tool",
    "sqlite_insert_tool",
    "sqlite_update_tool",
    "tool_specs_from_manifest",
    "translate_tool_calls",
]
