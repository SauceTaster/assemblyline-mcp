"""Guided MCP prompts — the protocol-native "skill" that ships in the server.

These encode AssemblyLine triage workflows and scoring semantics so the agent
interprets results correctly without an external skill. They work in any MCP
client (Claude Desktop/Code, Cursor, ...).
"""

from __future__ import annotations

from fastmcp import FastMCP

_SCORING = """\
AssemblyLine scoring (default thresholds; a deployment may customize them — see al_help_configuration):
- score < 0        -> safe (safelisted)
- 0-299            -> informative
- 300-699          -> suspicious
- 700-999          -> highly suspicious
- >= 1000          -> malicious
Use the verdict in the digest (it applies this deployment's thresholds); never hard-code a number."""

_SAFETY = """\
Notes: classification/TLP markings on results must be respected. Destructive actions
(delete, workflow run, set verdict/status) change server state — confirm with the user
first, and admin tools exist only when the server runs with AL_ALLOW_ADMIN=true."""


def register_prompts(mcp: FastMCP) -> None:
    @mcp.prompt(name="triage_file", tags={"assemblyline", "triage"})
    def triage_file(target: str) -> str:
        """Triage a file or hash in AssemblyLine and report a verdict."""
        return f"""\
Triage this file in AssemblyLine and give me a clear verdict: {target}

Workflow:
1. Call al_analyze (sha256={target!r} if it's a 64-hex hash, else url=... or content_base64=...).
   It submits and waits, then returns a digest. If it returns state="processing", poll
   al_submission_digest(sid=...) until completed.
2. Read the digest:
   - state the verdict and max_score,
   - list the flagged services and notable heuristics / AV detections,
   - list the network IOCs (domains, IPs, URIs) and any extracted children,
   - flag errored services if present.
3. If the user wants to pivot, use al_find_related on the strongest IOC or the hash.
4. Recommend next steps (e.g. set a verdict, block IOCs) but do not perform destructive
   actions without confirmation.

{_SCORING}

{_SAFETY}"""

    @mcp.prompt(name="investigate_hash", tags={"assemblyline", "hunt"})
    def investigate_hash(file_hash: str) -> str:
        """Investigate a hash: known results, IOCs, and related activity."""
        return f"""\
Investigate this hash in AssemblyLine: {file_hash}

Workflow:
1. al_file_info({file_hash!r}) and al_file_result({file_hash!r}) for what's already known
   (type, score, service results). If never seen, consider al_analyze(sha256={file_hash!r}).
2. If it maps to a submission, al_submission_digest for the verdict + IOCs, or
   al_submission_iocs to extract indicators directly.
3. Pivot: al_find_related({file_hash!r}) and al_find_related on each strong IOC
   (domain/IP/URI) to surface related submissions, files, and alerts.
4. Summarize: verdict, what the sample does, the IOC set, and related activity.

{_SCORING}

{_SAFETY}"""

    @mcp.prompt(name="review_alert", tags={"assemblyline", "triage"})
    def review_alert(alert_id: str) -> str:
        """Review an AssemblyLine alert and assess true/false positive."""
        return f"""\
Review AssemblyLine alert {alert_id} and assess whether it's a true positive.

Workflow:
1. al_alert({alert_id!r}) for the alert (score, file, status, linked submission sid).
2. al_submission_digest(sid=...) on the linked submission for the verdict, flagged
   services, heuristics/AV hits, and IOCs.
3. Decide true/false positive with reasoning grounded in the score and findings.
4. Recommend disposition (status/verdict/labels). Apply changes
   (al_alert_set_status / al_alert_set_verdict / al_alert_label) only after the user confirms.

{_SCORING}

{_SAFETY}"""
