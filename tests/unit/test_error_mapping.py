"""Unit tests for ClientError -> ToolError mapping."""

from __future__ import annotations

from fastmcp.exceptions import ToolError

from assemblyline_mcp.errors import ClientError, to_tool_error


def test_maps_known_status_with_friendly_label() -> None:
    err = to_tool_error(ClientError("denied", 403))
    assert isinstance(err, ToolError)
    text = str(err)
    assert "403" in text
    assert "forbidden" in text.lower()
    assert "denied" in text


def test_handles_bytes_message() -> None:
    err = to_tool_error(ClientError(b"weird bytes", 500))
    assert "weird bytes" in str(err)


def test_handles_missing_status_code() -> None:
    err = to_tool_error(ClientError("no code", None))
    assert "AssemblyLine API error" in str(err)
    assert "no code" in str(err)
