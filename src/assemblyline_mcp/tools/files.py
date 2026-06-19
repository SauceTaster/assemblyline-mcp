"""File artifact, result, and error inspection tools."""

from __future__ import annotations

import base64
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, read
from assemblyline_mcp.tools._base import al, settings_of

Sha256 = Annotated[str, Field(description="A SHA256 file hash (64 hex characters).")]


def register_files(mcp: FastMCP) -> None:
    @mcp.tool(name="al_file_info", annotations=read("Get file metadata"), tags={TAG_READ})
    async def al_file_info(ctx: Context, sha256: Sha256) -> dict[str, Any]:
        """Get the file metadata record (size, type, hashes, entropy, ...) by SHA256."""
        return await al(ctx).run(lambda c: c.file.info(sha256))

    @mcp.tool(name="al_file_result", annotations=read("Get file results"), tags={TAG_READ})
    async def al_file_result(
        ctx: Context,
        sha256: Sha256,
        service: Annotated[str | None, Field(description="Limit results to a single service name.")] = None,
    ) -> dict[str, Any]:
        """Get all AssemblyLine analysis results for a file (optionally one service)."""
        return await al(ctx).run(lambda c: c.file.result(sha256, service))

    @mcp.tool(name="al_file_score", annotations=read("Get file score"), tags={TAG_READ})
    async def al_file_score(ctx: Context, sha256: Sha256) -> Any:
        """Get the aggregate score for a file across all submissions."""
        return await al(ctx).run(lambda c: c.file.score(sha256))

    @mcp.tool(name="al_file_children", annotations=read("List extracted children"), tags={TAG_READ})
    async def al_file_children(ctx: Context, sha256: Sha256) -> Any:
        """List files extracted from (children of) the given file."""
        return await al(ctx).run(lambda c: c.file.children(sha256))

    @mcp.tool(name="al_file_strings", annotations=read("Get extracted strings"), tags={TAG_READ})
    async def al_file_strings(ctx: Context, sha256: Sha256) -> Any:
        """Get the extracted strings of a file."""
        return await al(ctx).run(lambda c: c.file.strings(sha256))

    @mcp.tool(name="al_file_hex", annotations=read("Get hex view"), tags={TAG_READ})
    async def al_file_hex(
        ctx: Context,
        sha256: Sha256,
        bytes_only: Annotated[bool, Field(description="Return only the raw hex bytes.")] = False,
        length: Annotated[int | None, Field(description="Max number of bytes to render.")] = None,
    ) -> Any:
        """Get the hex view of a file."""
        return await al(ctx).run(lambda c: c.file.hex(sha256, bytes_only=bytes_only, length=length))

    @mcp.tool(name="al_file_ascii", annotations=read("Get ASCII view"), tags={TAG_READ})
    async def al_file_ascii(ctx: Context, sha256: Sha256) -> Any:
        """Get the ASCII view of a file."""
        return await al(ctx).run(lambda c: c.file.ascii(sha256))

    @mcp.tool(name="al_file_ai_summary", annotations=read("AI file summary"), tags={TAG_READ})
    async def al_file_ai_summary(ctx: Context, sha256: Sha256) -> str:
        """Get the AI-generated natural-language summary of a file."""
        return await al(ctx).run(lambda c: c.file.ai_summary(sha256))

    @mcp.tool(name="al_file_download", annotations=read("Download file content"), tags={TAG_READ})
    async def al_file_download(
        ctx: Context,
        sha256: Sha256,
        encoding: Annotated[str | None, Field(description="Download encoding, e.g. 'raw' or 'cart'.")] = None,
        password: Annotated[str | None, Field(description="Password to apply to the archive container.")] = None,
    ) -> dict[str, Any]:
        """Download a file's bytes (base64-encoded, capped at AL_MAX_DOWNLOAD_BYTES).

        Returns the size, whether it was truncated, and the (possibly truncated)
        content as base64. Defanged: bytes are never executed, only returned.
        Oversized files are refused up front (their bytes are never fetched).
        """
        client = al(ctx)
        max_bytes = settings_of(ctx).max_download_bytes

        # Refuse oversized files before fetching, so the full body is never buffered.
        info = await client.run(lambda c: c.file.info(sha256))
        declared_size = int((info or {}).get("size") or 0)
        if declared_size > max_bytes:
            return {
                "sha256": sha256,
                "size": declared_size,
                "returned": 0,
                "truncated": True,
                "encoding": "base64",
                "content_base64": "",
                "note": f"File size {declared_size} exceeds AL_MAX_DOWNLOAD_BYTES ({max_bytes}); not downloaded.",
            }

        data = await client.run(lambda c: c.file.download(sha256, encoding=encoding, password=password))
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        raw = bytes(data or b"")
        body = raw[:max_bytes]
        return {
            "sha256": sha256,
            "size": len(raw),
            "returned": len(body),
            "truncated": len(raw) > max_bytes,
            "encoding": "base64",
            "content_base64": base64.b64encode(body).decode("ascii"),
        }

    @mcp.tool(name="al_result", annotations=read("Get a result by key"), tags={TAG_READ})
    async def al_result(
        ctx: Context,
        key: Annotated[str, Field(description="Result key (sha256.service.version.config).")],
    ) -> Any:
        """Get a single analysis result by its result key."""
        return await al(ctx).run(lambda c: c.result(key))

    @mcp.tool(name="al_error", annotations=read("Get an error by key"), tags={TAG_READ})
    async def al_error(
        ctx: Context,
        error_key: Annotated[str, Field(description="Error key.")],
    ) -> Any:
        """Get a single service error by its error key."""
        return await al(ctx).run(lambda c: c.error(error_key))

    @mcp.tool(name="al_hash_search", annotations=read("External hash lookup"), tags={TAG_READ})
    async def al_hash_search(
        ctx: Context,
        h: Annotated[str, Field(description="An MD5, SHA1, or SHA256 hash to look up.")],
        db: Annotated[str | None, Field(description="Restrict to a specific external data source.")] = None,
        max_timeout: Annotated[int | None, Field(description="Max seconds to wait for sources.")] = None,
    ) -> Any:
        """Look up a hash across the configured external data sources."""
        return await al(ctx).run(lambda c: c.hash_search(h, db=db, max_timeout=max_timeout))
