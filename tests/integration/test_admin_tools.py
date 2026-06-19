"""Integration tests for admin/destructive tools (registered only with allow_admin)."""

from __future__ import annotations

from collections.abc import Callable

from fastmcp import Client


async def test_submission_delete(make_server: Callable[..., object]) -> None:
    server = make_server(allow_admin=True)
    async with Client(server) as client:
        result = await client.call_tool("al_submission_delete", {"sid": "sub-1"})
    assert result.data["success"] is True


async def test_signature_change_status(make_server: Callable[..., object]) -> None:
    server = make_server(allow_admin=True)
    async with Client(server) as client:
        result = await client.call_tool("al_signature_change_status", {"signature_id": "sig-1", "status": "DISABLED"})
    assert result.data["success"] is True


async def test_system_clear_message(make_server: Callable[..., object]) -> None:
    server = make_server(allow_admin=True)
    async with Client(server) as client:
        result = await client.call_tool("al_system_clear_message", {})
    assert result.data["success"] is True


async def test_admin_tools_are_tagged_destructive(make_server: Callable[..., object]) -> None:
    server = make_server(allow_admin=True)
    async with Client(server) as client:
        tools = {t.name: t for t in await client.list_tools()}
    delete_tool = tools["al_submission_delete"]
    assert delete_tool.annotations is not None
    assert delete_tool.annotations.destructiveHint is True
    assert delete_tool.annotations.readOnlyHint is False
