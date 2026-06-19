"""High-level, agent-friendly analysis tools.

These sit on top of the raw API wrappers and do the interpretation an LLM would
otherwise have to do by hand: submit-and-wait, distil a verdict digest, extract
IOCs, and pivot on an indicator. This is what makes the server usable as a
triage assistant rather than a thin API mirror.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, TAG_WRITE, read, write
from assemblyline_mcp.digest import extract_iocs, summarize_submission
from assemblyline_mcp.tools._base import al

MAX_WAIT_SECONDS = 300
PivotIndex = Literal["submission", "file", "result", "alert"]


def _searcher(index: str, indicator: str, rows: int) -> Callable[[Any], Any]:
    """Build a thread-callable that searches one index for an indicator.

    The indicator is quoted as a Lucene phrase so reserved characters (``:``, ``/``,
    etc. in URLs/hashes) are not parsed as query syntax.
    """
    query = '"' + indicator.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def run(client: Any) -> Any:
        return getattr(client.search, index)(query, rows=rows)

    return run


async def _summary(client: Any, sid: str) -> dict[str, Any] | None:
    """Best-effort fetch of a submission summary (None if it fails)."""
    try:
        result = await client.run(lambda c: c.submission.summary(sid))
    except Exception:  # summary is best-effort enrichment
        return None
    return result if isinstance(result, dict) else None


async def _digest(client: Any, sid: str) -> dict[str, Any]:
    full = await client.run(lambda c: c.submission.full(sid))
    summary = await _summary(client, sid)
    thresholds = await client.verdict_thresholds()
    return summarize_submission(full, summary, thresholds)


def register_analysis(mcp: FastMCP) -> None:
    @mcp.tool(name="al_analyze", annotations=write("Analyze and return a verdict"), tags={TAG_WRITE})
    async def al_analyze(
        ctx: Context,
        sha256: Annotated[str | None, Field(description="Analyze an already-known file by hash.")] = None,
        url: Annotated[str | None, Field(description="Analyze a URL.")] = None,
        content_base64: Annotated[str | None, Field(description="Base64-encoded file bytes to analyze.")] = None,
        fname: Annotated[str | None, Field(description="Filename to record.")] = None,
        params: Annotated[
            dict[str, Any] | None, Field(description="Submission params (services, classification, ...).")
        ] = None,
        wait_seconds: Annotated[
            int,
            Field(
                description="Max seconds to wait for completion before returning a poll handle.",
                ge=0,
                le=MAX_WAIT_SECONDS,
            ),
        ] = 60,
    ) -> dict[str, Any]:
        """Submit a file/hash/URL, wait (up to wait_seconds) for analysis, and return a verdict digest.

        Provide exactly one of sha256, url, or content_base64. If analysis is still
        running when the wait elapses, returns the sid so you can poll with
        al_submission_digest. The digest gives the verdict, flagged services,
        heuristics, AV hits, network IOCs, and extracted children.
        """
        provided = [n for n, v in (("sha256", sha256), ("url", url), ("content_base64", content_base64)) if v]
        if len(provided) != 1:
            raise ToolError(
                "Provide exactly one of: sha256, url, content_base64 (got: " + (", ".join(provided) or "none") + ")"
            )
        try:
            content = base64.b64decode(content_base64, validate=True) if content_base64 else None
        except Exception as exc:
            raise ToolError(f"content_base64 is not valid base64: {exc}") from exc

        client = al(ctx)
        sub = await client.run(lambda c: c.submit(sha256=sha256, url=url, content=content, fname=fname, params=params))
        sid = sub.get("sid")
        if not sid:
            raise ToolError("submission did not return a sid")

        deadline = max(0, min(MAX_WAIT_SECONDS, int(wait_seconds)))
        waited = 0
        while True:
            completed = bool(await client.run(lambda c: c.submission.is_completed(sid)))
            if completed or waited >= deadline:
                break
            await ctx.report_progress(progress=waited, total=deadline, message=f"analyzing {sid}")
            step = min(5, max(1, deadline - waited))
            await asyncio.sleep(step)
            waited += step

        if not completed:
            return {
                "sid": sid,
                "state": "processing",
                "completed": False,
                "message": f"Still analyzing after {deadline}s. Poll with al_submission_digest(sid='{sid}').",
            }
        return {"completed": True, **(await _digest(client, sid))}

    @mcp.tool(name="al_submission_digest", annotations=read("Submission verdict digest"), tags={TAG_READ})
    async def al_submission_digest(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Return a concise verdict digest for a submission (verdict, flagged services, heuristics, IOCs, children)."""
        return await _digest(al(ctx), sid)

    @mcp.tool(name="al_submission_iocs", annotations=read("Extract IOCs"), tags={TAG_READ})
    async def al_submission_iocs(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, list[str]]:
        """Extract network IOCs (domains, IPs, URIs, emails) and AV detections from a submission."""
        summary = await _summary(al(ctx), sid)
        return extract_iocs((summary or {}).get("tags"))

    @mcp.tool(name="al_find_related", annotations=read("Pivot on an indicator"), tags={TAG_READ})
    async def al_find_related(
        ctx: Context,
        indicator: Annotated[str, Field(description="A hash, domain, IP, or URL to pivot on.")],
        indices: Annotated[
            list[PivotIndex] | None, Field(description="Indices to search (default: submission, file, alert).")
        ] = None,
        rows: Annotated[int, Field(description="Max hits per index.", ge=1, le=100)] = 10,
    ) -> dict[str, Any]:
        """Find submissions/files/alerts related to an indicator (hash, domain, IP, or URL)."""
        targets = indices or ["submission", "file", "alert"]
        client = al(ctx)
        out: dict[str, Any] = {}
        for index in targets:
            result = await client.run(_searcher(index, indicator, rows))
            out[index] = {"total": (result or {}).get("total"), "items": (result or {}).get("items", [])}
        return out
