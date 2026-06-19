"""Alert inspection and workflow tools."""

from __future__ import annotations

from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, TAG_WRITE, read, write
from assemblyline_mcp.tools._base import al

AlertId = Annotated[str, Field(description="The alert ID.")]


def register_alerts(mcp: FastMCP) -> None:
    @mcp.tool(name="al_alert", annotations=read("Get an alert"), tags={TAG_READ})
    async def al_alert(ctx: Context, alert_id: AlertId) -> dict[str, Any]:
        """Get a single alert by its ID."""
        return await al(ctx).run(lambda c: c.alert(alert_id))

    @mcp.tool(name="al_alert_list", annotations=read("List alerts"), tags={TAG_READ})
    async def al_alert_list(
        ctx: Context,
        q: Annotated[str | None, Field(description="Lucene query string.")] = None,
        fq: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        tc_start: Annotated[str | None, Field(description="Time window start.")] = None,
        tc: Annotated[str | None, Field(description="Time constraint, e.g. '24h'.")] = None,
        offset: Annotated[int, Field(description="Result offset for paging.", ge=0)] = 0,
        rows: Annotated[int, Field(description="Max alerts to return.", ge=1, le=500)] = 25,
        use_archive: Annotated[bool, Field(description="Include the archive.")] = False,
    ) -> dict[str, Any]:
        """List alerts, optionally filtered by query, filter queries, and time window."""
        return await al(ctx).run(
            lambda c: c.alert.list(
                fq=fq or [], q=q, tc_start=tc_start, tc=tc, offset=offset, rows=rows, use_archive=use_archive
            )
        )

    @mcp.tool(name="al_alert_grouped", annotations=read("Group alerts"), tags={TAG_READ})
    async def al_alert_grouped(
        ctx: Context,
        field: Annotated[str, Field(description="Field to group alerts by.")],
        q: Annotated[str | None, Field(description="Lucene query string.")] = None,
        fq: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        tc: Annotated[str | None, Field(description="Time constraint, e.g. '24h'.")] = None,
        offset: Annotated[int, Field(description="Result offset for paging.", ge=0)] = 0,
        rows: Annotated[int, Field(description="Max groups to return.", ge=1, le=500)] = 25,
    ) -> dict[str, Any]:
        """Group alerts by a field (e.g. 'status', 'priority')."""
        return await al(ctx).run(lambda c: c.alert.grouped(field, fq=fq or [], q=q, tc=tc, offset=offset, rows=rows))

    @mcp.tool(name="al_alert_statistics", annotations=read("Alert statistics"), tags={TAG_READ})
    async def al_alert_statistics(
        ctx: Context,
        q: Annotated[str | None, Field(description="Lucene query string.")] = None,
        fq: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        tc: Annotated[str | None, Field(description="Time constraint, e.g. '24h'.")] = None,
    ) -> dict[str, Any]:
        """Get aggregate statistics across alerts."""
        return await al(ctx).run(lambda c: c.alert.statistics(fq=fq or [], q=q, tc=tc))

    @mcp.tool(name="al_alert_label", annotations=write("Add alert labels"), tags={TAG_WRITE})
    async def al_alert_label(
        ctx: Context,
        alert_id: AlertId,
        labels: Annotated[list[str], Field(description="One or more labels to add.")],
    ) -> dict[str, Any]:
        """Add one or more labels to an alert."""
        return await al(ctx).run(lambda c: c.alert.label(alert_id, *labels))

    @mcp.tool(name="al_alert_set_priority", annotations=write("Set alert priority", idempotent=True), tags={TAG_WRITE})
    async def al_alert_set_priority(
        ctx: Context,
        alert_id: AlertId,
        priority: Annotated[str, Field(description="Priority, e.g. LOW/MEDIUM/HIGH/CRITICAL.")],
    ) -> dict[str, Any]:
        """Set the priority of an alert."""
        return await al(ctx).run(lambda c: c.alert.priority(alert_id, priority))

    @mcp.tool(name="al_alert_set_status", annotations=write("Set alert status", idempotent=True), tags={TAG_WRITE})
    async def al_alert_set_status(
        ctx: Context,
        alert_id: AlertId,
        status: Annotated[str, Field(description="Status, e.g. MALICIOUS/NON_MALICIOUS/ASSESS/TRIAGE.")],
    ) -> dict[str, Any]:
        """Set the triage status of an alert."""
        return await al(ctx).run(lambda c: c.alert.status(alert_id, status))

    @mcp.tool(name="al_alert_set_verdict", annotations=write("Set alert verdict", idempotent=True), tags={TAG_WRITE})
    async def al_alert_set_verdict(
        ctx: Context,
        alert_id: AlertId,
        verdict: Annotated[str, Field(description="'malicious' or 'non_malicious'.")],
    ) -> dict[str, Any]:
        """Set the malicious / non_malicious verdict on an alert."""
        return await al(ctx).run(lambda c: c.alert.verdict(alert_id, verdict))

    @mcp.tool(
        name="al_alert_take_ownership", annotations=write("Take alert ownership", idempotent=True), tags={TAG_WRITE}
    )
    async def al_alert_take_ownership(ctx: Context, alert_id: AlertId) -> dict[str, Any]:
        """Take ownership of an alert for the current user."""
        return await al(ctx).run(lambda c: c.alert.ownership(alert_id))
