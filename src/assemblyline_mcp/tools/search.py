"""Parameterized Lucene search tools across AssemblyLine indices."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastmcp import Context, FastMCP
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, read
from assemblyline_mcp.tools._base import al

Index = Literal[
    "alert",
    "badlist",
    "file",
    "heuristic",
    "result",
    "safelist",
    "signature",
    "submission",
    "workflow",
]
IndexArg = Annotated[Index, Field(description="The AssemblyLine index to search.")]


def register_search(mcp: FastMCP) -> None:
    @mcp.tool(name="al_search", annotations=read("Search an index"), tags={TAG_READ})
    async def al_search(
        ctx: Context,
        index: IndexArg,
        query: Annotated[str, Field(description="Lucene query string, e.g. 'max_score:>=1000'.")],
        filters: Annotated[list[str] | None, Field(description="Lucene filter queries (AND-ed).")] = None,
        fl: Annotated[str | None, Field(description="Comma-separated field list to return.")] = None,
        offset: Annotated[int, Field(description="Result offset for paging.", ge=0)] = 0,
        rows: Annotated[int, Field(description="Max rows to return.", ge=1, le=500)] = 25,
        sort: Annotated[str | None, Field(description="Sort expression, e.g. 'times.submitted desc'.")] = None,
        use_archive: Annotated[bool, Field(description="Include the archive.")] = False,
    ) -> dict[str, Any]:
        """Run a Lucene search over an AssemblyLine index and return matching items."""
        return await al(ctx).run(
            lambda c: getattr(c.search, index)(
                query, filters=filters, fl=fl, offset=offset, rows=rows, sort=sort, use_archive=use_archive
            )
        )

    @mcp.tool(name="al_search_facet", annotations=read("Facet a field"), tags={TAG_READ})
    async def al_search_facet(
        ctx: Context,
        index: IndexArg,
        field: Annotated[str, Field(description="Field to facet on.")],
        query: Annotated[str | None, Field(description="Restrict the facet to this query.")] = None,
        mincount: Annotated[int | None, Field(description="Only return values with at least this count.")] = None,
        filters: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        size: Annotated[int | None, Field(description="Max number of facet values.")] = None,
    ) -> dict[str, Any]:
        """Return facet counts ({value: count}) for a field in an index."""
        return await al(ctx).run(
            lambda c: getattr(c.search.facet, index)(field, query=query, mincount=mincount, filters=filters, size=size)
        )

    @mcp.tool(name="al_search_stats", annotations=read("Numeric field stats"), tags={TAG_READ})
    async def al_search_stats(
        ctx: Context,
        index: IndexArg,
        field: Annotated[str, Field(description="Numeric field to compute stats on.")],
        query: Annotated[str | None, Field(description="Restrict the stats to this query.")] = None,
        filters: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
    ) -> dict[str, Any]:
        """Return count/min/max/avg/sum statistics for a numeric field."""
        return await al(ctx).run(lambda c: getattr(c.search.stats, index)(field, query=query, filters=filters))

    @mcp.tool(name="al_search_histogram", annotations=read("Field histogram"), tags={TAG_READ})
    async def al_search_histogram(
        ctx: Context,
        index: IndexArg,
        field: Annotated[str, Field(description="Date or numeric field to bucket.")],
        query: Annotated[str | None, Field(description="Restrict the histogram to this query.")] = None,
        mincount: Annotated[int | None, Field(description="Only return buckets with at least this count.")] = None,
        filters: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
        start: Annotated[str | None, Field(description="Histogram start (date or number).")] = None,
        end: Annotated[str | None, Field(description="Histogram end (date or number).")] = None,
        gap: Annotated[str | None, Field(description="Bucket gap, e.g. '1d' or a number.")] = None,
    ) -> dict[str, Any]:
        """Return a date/number histogram ({bucket: count}) for a field."""
        return await al(ctx).run(
            lambda c: getattr(c.search.histogram, index)(
                field, query=query, mincount=mincount, filters=filters, start=start, end=end, gap=gap
            )
        )

    @mcp.tool(name="al_search_grouped", annotations=read("Grouped search"), tags={TAG_READ})
    async def al_search_grouped(
        ctx: Context,
        index: IndexArg,
        field: Annotated[str, Field(description="Field to group results by.")],
        query: Annotated[str | None, Field(description="Lucene query string.")] = None,
        group_sort: Annotated[str | None, Field(description="Sort within each group.")] = None,
        limit: Annotated[int | None, Field(description="Max items per group.")] = None,
        offset: Annotated[int | None, Field(description="Result offset for paging.")] = None,
        rows: Annotated[int | None, Field(description="Max groups to return.")] = None,
        sort: Annotated[str | None, Field(description="Sort expression for groups.")] = None,
        fl: Annotated[str | None, Field(description="Comma-separated field list to return.")] = None,
        filters: Annotated[list[str] | None, Field(description="Lucene filter queries.")] = None,
    ) -> dict[str, Any]:
        """Group search results by a field and return the grouped buckets."""
        return await al(ctx).run(
            lambda c: getattr(c.search.grouped, index)(
                field,
                group_sort=group_sort,
                limit=limit,
                query=query,
                filters=filters,
                offset=offset,
                rows=rows,
                sort=sort,
                fl=fl,
            )
        )

    @mcp.tool(name="al_search_fields", annotations=read("Index field schema"), tags={TAG_READ})
    async def al_search_fields(
        ctx: Context,
        index: IndexArg,
    ) -> dict[str, Any]:
        """Return the searchable field schema for an index."""
        return await al(ctx).run(lambda c: getattr(c.search.fields, index)())
