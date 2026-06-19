"""The admin tools must not exist unless AL_ALLOW_ADMIN is enabled."""

from __future__ import annotations

from collections.abc import Callable

from fastmcp import Client

ADMIN_TOOL = "al_submission_delete"
ALWAYS_TOOL = "al_submit"


async def test_admin_tools_absent_by_default(server: object) -> None:
    async with Client(server) as client:
        names = {tool.name for tool in await client.list_tools()}
    assert ALWAYS_TOOL in names
    assert ADMIN_TOOL not in names


async def test_admin_tools_present_when_allowed(make_server: Callable[..., object]) -> None:
    server = make_server(allow_admin=True)
    async with Client(server) as client:
        names = {tool.name for tool in await client.list_tools()}
    assert ADMIN_TOOL in names
