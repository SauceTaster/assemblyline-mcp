"""Mapping of AssemblyLine client errors to MCP-facing ``ToolError``s.

The AssemblyLine client raises ``ClientError`` (carrying ``status_code``,
``api_response`` and ``api_version``) for every API failure. We translate those
into ``fastmcp.exceptions.ToolError``, whose message is always surfaced to the
client verbatim (even when ``mask_error_details=True``).
"""

from __future__ import annotations

from fastmcp.exceptions import ToolError

__all__ = ["ClientError", "to_tool_error"]

try:  # The canonical location in assemblyline-client 4.x
    from assemblyline_client.v4_client.common.utils import ClientError
except Exception:  # pragma: no cover - defensive fallback if the path ever moves

    class ClientError(Exception):  # type: ignore[no-redef]
        """Fallback stand-in used only if the real ClientError cannot be imported."""

        status_code: int | None = None


_FRIENDLY: dict[int, str] = {
    400: "bad request",
    401: "authentication failed",
    403: "forbidden — insufficient privileges",
    404: "not found",
    422: "validation error",
    429: "rate limited or retries exhausted",
    495: "TLS/SSL error",
    503: "service unavailable — quota exceeded?",
}


def to_tool_error(exc: ClientError) -> ToolError:
    """Translate an AssemblyLine ``ClientError`` into a ``ToolError``."""
    code = getattr(exc, "status_code", None)
    # ClientError stores the message only in args (there is no .message attribute).
    raw = exc.args[0] if exc.args else str(exc)
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8", "replace")
    raw = str(raw).strip()

    if isinstance(code, int):
        label = _FRIENDLY.get(code, "API error")
        return ToolError(f"AssemblyLine API error [{code} {label}]: {raw}")
    return ToolError(f"AssemblyLine API error: {raw}")
