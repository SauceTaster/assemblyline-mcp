---
name: assemblyline-triage
description: >-
  Triage files, hashes, URLs, and alerts with AssemblyLine 4 via the
  assemblyline-mcp server. Use when the user asks to analyze/triage a sample,
  investigate a hash or IOC, assess an AssemblyLine alert, or decide if something
  is malicious. Requires the `assemblyline-mcp` MCP server to be connected.
---

# AssemblyLine triage

> **Optional.** The `assemblyline-mcp` server already ships these workflows as MCP
> prompts (`triage_file`, `investigate_hash`, `review_alert`). This skill is a
> richer, Claude-specific version of the same guidance. The server is fully usable
> without it.

You triage malware/suspicious files through the `assemblyline-mcp` tools. Prefer the
high-level tools; drop to raw tools only when you need detail they don't expose.

## Scoring (how to read a verdict)

AssemblyLine assigns a `max_score`. Verdict bands use the deployment's configured
thresholds (defaults below; negative = safelisted). **Always report the `verdict`
field from the digest — don't hard-code a number** (a deployment may customize the
thresholds; check `al_help_configuration`).

| Score | Verdict |
|------|---------|
| `< 0` | safe (safelisted) |
| `0–299` | informative |
| `300–699` | suspicious |
| `700–999` | highly suspicious |
| `>= 1000` | malicious |

## Triage a file or hash

1. `al_analyze` — pass `sha256=` for a 64-hex hash, `url=` for a URL, or
   `content_base64=` for raw bytes. It submits, waits, and returns a digest. If it
   returns `state="processing"`, poll `al_submission_digest(sid=...)` until done.
2. Report from the digest: **verdict + max_score**, the **flagged services** and
   notable **heuristics / AV detections**, the **network IOCs** (domains, IPs, URIs),
   and any **extracted children** (with their types). Call out **errored services**.
3. To go deeper on a child or a specific service, use `al_file_result`,
   `al_file_strings`, or `al_submission_full`.

## Investigate / pivot on an indicator

- `al_submission_iocs(sid)` to pull the indicator set from a submission.
- `al_find_related(indicator=...)` to find related submissions/files/alerts for a
  hash, domain, IP, or URL. Pivot on the strongest IOCs to map related activity.

## Review an alert

1. `al_alert(alert_id)` → score, file, status, and the linked submission `sid`.
2. `al_submission_digest(sid=...)` for the verdict and findings.
3. Conclude **true/false positive** with reasoning grounded in the score and findings.

## Safety

- Read-only tools never change AssemblyLine state.
- Destructive/state-changing actions (`al_submission_set_verdict`,
  `al_alert_set_status`/`set_verdict`/`label`, and any `admin` tool) change server
  state — **confirm with the user before performing them.** Admin tools exist only
  when the server runs with `AL_ALLOW_ADMIN=true`.
- `al_file_download` returns base64 bytes only and never executes a sample; treat
  any downloaded bytes as potentially malicious and do not run them.
