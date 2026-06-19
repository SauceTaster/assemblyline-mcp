"""Submission and ingest tools."""

from __future__ import annotations

import base64
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, TAG_WRITE, read, write
from assemblyline_mcp.tools._base import al

Sha256 = Annotated[str, Field(description="A SHA256 file hash (64 hex characters).")]


def register_submission(mcp: FastMCP) -> None:
    @mcp.tool(name="al_submit", annotations=write("Submit to AssemblyLine"), tags={TAG_WRITE})
    async def al_submit(
        ctx: Context,
        sha256: Annotated[str | None, Field(description="Submit an already-known file by hash.")] = None,
        url: Annotated[str | None, Field(description="Submit a URL for fetching and analysis.")] = None,
        content_base64: Annotated[str | None, Field(description="Base64-encoded file bytes to upload.")] = None,
        fname: Annotated[str | None, Field(description="Filename to record for the submission.")] = None,
        params: Annotated[
            dict[str, Any] | None, Field(description="Submission params (classification, ttl, services, ...).")
        ] = None,
        metadata: Annotated[dict[str, Any] | None, Field(description="Arbitrary metadata to attach.")] = None,
        submission_profile: Annotated[str | None, Field(description="Server-side submission profile name.")] = None,
    ) -> dict[str, Any]:
        """Submit a file (base64), a known SHA256, or a URL to AssemblyLine for analysis.

        Provide exactly one of ``sha256``, ``url``, or ``content_base64``. Returns the
        created submission record, including its ``sid`` for later polling.
        """
        provided = [name for name, val in (("sha256", sha256), ("url", url), ("content_base64", content_base64)) if val]
        if len(provided) != 1:
            raise ToolError(
                "Provide exactly one of: sha256, url, content_base64 (got: " + (", ".join(provided) or "none") + ")"
            )
        try:
            content = base64.b64decode(content_base64, validate=True) if content_base64 else None
        except Exception as exc:
            raise ToolError(f"content_base64 is not valid base64: {exc}") from exc
        return await al(ctx).run(
            lambda c: c.submit(
                sha256=sha256,
                url=url,
                content=content,
                fname=fname,
                params=params,
                metadata=metadata,
                submission_profile=submission_profile,
            )
        )

    @mcp.tool(name="al_ingest", annotations=write("Ingest to AssemblyLine"), tags={TAG_WRITE})
    async def al_ingest(
        ctx: Context,
        sha256: Annotated[str | None, Field(description="Ingest an already-known file by hash.")] = None,
        url: Annotated[str | None, Field(description="Ingest a URL for fetching and analysis.")] = None,
        content_base64: Annotated[str | None, Field(description="Base64-encoded file bytes to upload.")] = None,
        fname: Annotated[str | None, Field(description="Filename to record for the submission.")] = None,
        params: Annotated[dict[str, Any] | None, Field(description="Submission params.")] = None,
        metadata: Annotated[dict[str, Any] | None, Field(description="Arbitrary metadata to attach.")] = None,
        alert: Annotated[bool, Field(description="Raise an alert on completion.")] = False,
        nq: Annotated[str | None, Field(description="Notification queue name for results.")] = None,
        nt: Annotated[int | None, Field(description="Notification threshold (min score to notify).")] = None,
        submission_profile: Annotated[str | None, Field(description="Server-side submission profile name.")] = None,
    ) -> dict[str, Any]:
        """Queue a file/hash/URL via the high-throughput ingest path (fire-and-forget).

        Provide exactly one of ``sha256``, ``url``, or ``content_base64``. Results are
        delivered to the notification queue ``nq`` (drain it with al_ingest_get_messages).
        """
        provided = [name for name, val in (("sha256", sha256), ("url", url), ("content_base64", content_base64)) if val]
        if len(provided) != 1:
            raise ToolError(
                "Provide exactly one of: sha256, url, content_base64 (got: " + (", ".join(provided) or "none") + ")"
            )
        try:
            content = base64.b64decode(content_base64, validate=True) if content_base64 else None
        except Exception as exc:
            raise ToolError(f"content_base64 is not valid base64: {exc}") from exc
        return await al(ctx).run(
            lambda c: c.ingest(
                sha256=sha256,
                url=url,
                content=content,
                fname=fname,
                params=params,
                metadata=metadata,
                alert=alert,
                nq=nq,
                nt=nt,
                submission_profile=submission_profile,
            )
        )

    @mcp.tool(name="al_ingest_get_messages", annotations=read("Drain ingest notifications"), tags={TAG_READ})
    async def al_ingest_get_messages(
        ctx: Context,
        nq: Annotated[str, Field(description="Notification queue name.")],
        page_size: Annotated[int | None, Field(description="Max messages to return.")] = None,
    ) -> list[Any]:
        """Drain completed-ingest notification messages from a notification queue."""
        return await al(ctx).run(lambda c: c.ingest.get_message_list(nq, page_size))

    @mcp.tool(name="al_submission", annotations=read("Get submission"), tags={TAG_READ})
    async def al_submission(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Get a submission record by its SID."""
        return await al(ctx).run(lambda c: c.submission(sid))

    @mcp.tool(name="al_submission_full", annotations=read("Get full submission"), tags={TAG_READ})
    async def al_submission_full(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Get the full submission: results, errors, file tree, and file infos."""
        return await al(ctx).run(lambda c: c.submission.full(sid))

    @mcp.tool(name="al_submission_summary", annotations=read("Get submission summary"), tags={TAG_READ})
    async def al_submission_summary(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Get the tag/heuristic summary view of a submission."""
        return await al(ctx).run(lambda c: c.submission.summary(sid))

    @mcp.tool(name="al_submission_tree", annotations=read("Get submission file tree"), tags={TAG_READ})
    async def al_submission_tree(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Get the file tree of a submission."""
        return await al(ctx).run(lambda c: c.submission.tree(sid))

    @mcp.tool(name="al_submission_report", annotations=read("Get submission report"), tags={TAG_READ})
    async def al_submission_report(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> dict[str, Any]:
        """Get the analyst report view of a submission."""
        return await al(ctx).run(lambda c: c.submission.report(sid))

    @mcp.tool(name="al_submission_file", annotations=read("Get per-file submission results"), tags={TAG_READ})
    async def al_submission_file(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
        sha256: Sha256,
        results: Annotated[list[str] | None, Field(description="Limit to these result keys.")] = None,
        errors: Annotated[list[str] | None, Field(description="Limit to these error keys.")] = None,
    ) -> dict[str, Any]:
        """Get the results and errors for one file within a submission."""
        return await al(ctx).run(lambda c: c.submission.file(sid, sha256, results=results, errors=errors))

    @mcp.tool(name="al_submission_is_completed", annotations=read("Check submission completion"), tags={TAG_READ})
    async def al_submission_is_completed(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
    ) -> bool:
        """Return True if the submission has finished processing."""
        return await al(ctx).run(lambda c: c.submission.is_completed(sid))

    @mcp.tool(name="al_submission_list", annotations=read("List submissions"), tags={TAG_READ})
    async def al_submission_list(
        ctx: Context,
        user: Annotated[str | None, Field(description="Filter by submitting user.")] = None,
        group: Annotated[str | None, Field(description="Filter by group.")] = None,
        fq: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        rows: Annotated[int, Field(description="Max rows to return.", ge=1, le=500)] = 25,
        offset: Annotated[int, Field(description="Result offset for paging.", ge=0)] = 0,
        use_archive: Annotated[bool, Field(description="Include the archive.")] = False,
    ) -> dict[str, Any]:
        """List submissions, optionally filtered by user, group, or Lucene filter queries."""
        return await al(ctx).run(
            lambda c: c.submission.list(
                user=user, group=group, fq=fq, rows=rows, offset=offset, use_archive=use_archive
            )
        )

    @mcp.tool(name="al_submission_set_verdict", annotations=write("Set submission verdict"), tags={TAG_WRITE})
    async def al_submission_set_verdict(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID.")],
        verdict: Annotated[str, Field(description="'malicious' or 'non_malicious'.")],
    ) -> dict[str, Any]:
        """Set the malicious / non_malicious verdict on a submission."""
        if verdict not in ("malicious", "non_malicious"):
            raise ToolError("verdict must be 'malicious' or 'non_malicious'")
        return await al(ctx).run(lambda c: c.submission.set_verdict(sid, verdict))
