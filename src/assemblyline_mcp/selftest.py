"""Built-in end-to-end self-test.

Boots the in-package mock AssemblyLine server, builds the real MCP server, opens
an in-memory client, and exercises every registered tool with canned, safe
arguments — printing a PASS/FAIL/SKIP table. This is the shippable form of the
e2e suite: it runs without pytest, anywhere, on any architecture.
"""

from __future__ import annotations

import asyncio
import os
from contextlib import suppress

from fastmcp import Client

from assemblyline_mcp.mock_al import run_mock_al

SAFE_SHA = "a" * 64

# Canned, safe arguments for every read-only tool.
READ_ARGS: dict[str, dict[str, object]] = {
    "al_ingest_get_messages": {"nq": "selftest"},
    "al_submission": {"sid": "sub-test"},
    "al_submission_full": {"sid": "sub-test"},
    "al_submission_summary": {"sid": "sub-test"},
    "al_submission_tree": {"sid": "sub-test"},
    "al_submission_report": {"sid": "sub-test"},
    "al_submission_file": {"sid": "sub-test", "sha256": SAFE_SHA},
    "al_submission_is_completed": {"sid": "sub-test"},
    "al_submission_list": {},
    "al_search": {"index": "submission", "query": "*:*"},
    "al_search_facet": {"index": "alert", "field": "status"},
    "al_search_stats": {"index": "submission", "field": "max_score"},
    "al_search_histogram": {"index": "submission", "field": "times.submitted"},
    "al_search_grouped": {"index": "alert", "field": "status"},
    "al_search_fields": {"index": "submission"},
    "al_file_info": {"sha256": SAFE_SHA},
    "al_file_result": {"sha256": SAFE_SHA},
    "al_file_score": {"sha256": SAFE_SHA},
    "al_file_children": {"sha256": SAFE_SHA},
    "al_file_strings": {"sha256": SAFE_SHA},
    "al_file_hex": {"sha256": SAFE_SHA},
    "al_file_ascii": {"sha256": SAFE_SHA},
    "al_file_ai_summary": {"sha256": SAFE_SHA},
    "al_file_download": {"sha256": SAFE_SHA},
    "al_result": {"key": f"{SAFE_SHA}.AntiVirus.v4_0.x"},
    "al_error": {"error_key": f"{SAFE_SHA}.AntiVirus.v4_0.e.x"},
    "al_hash_search": {"h": SAFE_SHA},
    "al_alert": {"alert_id": "alert-test"},
    "al_alert_list": {},
    "al_alert_grouped": {"field": "status"},
    "al_alert_statistics": {},
    "al_whoami": {},
    "al_user_quotas": {},
    "al_help_configuration": {},
    "al_help_constants": {},
    "al_help_classification": {},
    "al_heuristics": {"heuristic_id": "AV.HEUR.1"},
    "al_submission_digest": {"sid": "sub-test"},
    "al_submission_iocs": {"sid": "sub-test"},
    "al_find_related": {"indicator": "evil.example.com"},
}

WRITE_ARGS: dict[str, dict[str, object]] = {
    "al_submit": {"sha256": SAFE_SHA},
    "al_analyze": {"sha256": SAFE_SHA, "wait_seconds": 5},
    "al_ingest": {"sha256": SAFE_SHA, "nq": "selftest"},
    "al_submission_set_verdict": {"sid": "sub-test", "verdict": "non_malicious"},
    "al_alert_label": {"alert_id": "alert-test", "labels": ["SELFTEST"]},
    "al_alert_set_priority": {"alert_id": "alert-test", "priority": "LOW"},
    "al_alert_set_status": {"alert_id": "alert-test", "status": "ASSESS"},
    "al_alert_set_verdict": {"alert_id": "alert-test", "verdict": "non_malicious"},
    "al_alert_take_ownership": {"alert_id": "alert-test"},
}

ADMIN_ARGS: dict[str, dict[str, object]] = {
    "al_submission_delete": {"sid": "sub-test"},
    "al_file_delete_from_filestore": {"sha256": SAFE_SHA},
    "al_alert_remove_label": {"alert_id": "alert-test", "labels": ["SELFTEST"]},
    "al_workflow_run": {"workflow_id": "wf-test"},
    "al_workflow_delete": {"workflow_id": "wf-test"},
    "al_signature_change_status": {"signature_id": "sig-test", "status": "DISABLED"},
    "al_signature_delete": {"signature_id": "sig-test"},
    "al_badlist_delete": {"badlist_id": "bl-test"},
    "al_safelist_delete": {"safelist_id": "sl-test"},
    "al_service_delete": {"service_name": "Sample"},
    "al_system_set_message": {"message": {"title": "t", "severity": "info", "message": "m"}},
    "al_system_clear_message": {},
}


async def _run(include_write: bool, include_admin: bool) -> int:
    args_table: dict[str, dict[str, object]] = dict(READ_ARGS)
    if include_write:
        args_table.update(WRITE_ARGS)
    if include_admin:
        args_table.update(ADMIN_ARGS)

    saved = {k: os.environ.get(k) for k in ("AL_URL", "AL_APIKEY_USER", "AL_APIKEY", "AL_ALLOW_ADMIN")}
    results: list[tuple[str, str, str]] = []
    try:
        with run_mock_al() as url:
            os.environ["AL_URL"] = url
            os.environ["AL_APIKEY_USER"] = "admin"
            os.environ["AL_APIKEY"] = "selftest:fake-key"
            os.environ["AL_ALLOW_ADMIN"] = "true" if include_admin else "false"

            from assemblyline_mcp.config import Settings
            from assemblyline_mcp.server import create_server

            server = create_server(Settings(), enforce_admin_scope=False)
            async with Client(server) as client:
                tools = await client.list_tools()
                for tool in sorted(tools, key=lambda t: t.name):
                    if tool.name not in args_table:
                        # Tool exists but was not selected for this run.
                        if (tool.name in WRITE_ARGS and not include_write) or (
                            tool.name in ADMIN_ARGS and not include_admin
                        ):
                            results.append((tool.name, "SKIP", "not selected"))
                        else:
                            results.append((tool.name, "FAIL", "no canned arguments (unknown tool)"))
                        continue
                    try:
                        await client.call_tool(tool.name, args_table[tool.name])
                        results.append((tool.name, "PASS", ""))
                    except Exception as exc:
                        results.append((tool.name, "FAIL", str(exc)))
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    return _report(results, include_write, include_admin)


def _report(results: list[tuple[str, str, str]], include_write: bool, include_admin: bool) -> int:
    width = max((len(name) for name, _, _ in results), default=10)
    print(f"\nAssemblyLine MCP self-test  (write={include_write}, admin={include_admin})\n")
    passed = failed = skipped = 0
    for name, status, detail in results:
        if status == "PASS":
            passed += 1
        elif status == "SKIP":
            skipped += 1
        else:
            failed += 1
        suffix = f"  {detail}" if detail else ""
        print(f"  [{status:^4}] {name:<{width}}{suffix}")
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    print("RESULT: " + ("OK" if failed == 0 else "FAILED"))
    return 1 if failed else 0


def run_selftest(*, include_write: bool = False, include_admin: bool = False) -> int:
    """Run the self-test and return a process exit code (0 = all passed)."""
    with suppress(KeyboardInterrupt):
        return asyncio.run(_run(include_write, include_admin))
    return 130
