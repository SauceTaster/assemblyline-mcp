"""Integration tests for system/help/identity tools."""

from __future__ import annotations

from fastmcp import Client


async def test_whoami(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_whoami", {})
    assert result.data["username"] == "admin"
    assert result.data["is_admin"] is True


async def test_user_quotas(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_user_quotas", {})
    assert result.data["daily_api"] == 5000
    assert result.data["daily_submission"] == 1000


async def test_help_constants(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_help_constants", {})
    assert "priorities" in result.data


async def test_tool_count_is_comprehensive(server: object) -> None:
    async with Client(server) as client:
        names = {tool.name for tool in await client.list_tools()}
    # Read + write tools (admin excluded by default); guards against accidental loss.
    assert len(names) >= 40
    assert {"al_submit", "al_search", "al_alert", "al_whoami"} <= names
