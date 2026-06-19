"""The guided MCP prompts ship with the server (no external skill required)."""

from __future__ import annotations

from fastmcp import Client

EXPECTED = {"triage_file", "investigate_hash", "review_alert"}


async def test_prompts_are_registered(server: object) -> None:
    async with Client(server) as client:
        names = {p.name for p in await client.list_prompts()}
    assert names >= EXPECTED


async def test_triage_prompt_embeds_target_and_scoring(server: object) -> None:
    async with Client(server) as client:
        result = await client.get_prompt("triage_file", {"target": "a" * 64})
    text = result.messages[0].content.text
    assert "a" * 64 in text
    assert "al_analyze" in text
    assert "malicious" in text.lower()  # scoring semantics are present


async def test_review_alert_prompt(server: object) -> None:
    async with Client(server) as client:
        result = await client.get_prompt("review_alert", {"alert_id": "alert-1"})
    text = result.messages[0].content.text
    assert "alert-1" in text
    assert "al_submission_digest" in text
