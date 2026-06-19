"""Integration tests for alert tools."""

from __future__ import annotations

from fastmcp import Client


async def test_get_alert(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_alert", {"alert_id": "alert-1"})
    assert result.data["alert_id"] == "alert-1"


async def test_alert_list(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_alert_list", {})
    assert set(result.data) >= {"total", "items"}


async def test_alert_label_write(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_alert_label", {"alert_id": "alert-1", "labels": ["MALWARE"]})
    assert result.data["success"] is True
