"""An async-friendly wrapper around the (synchronous) AssemblyLine client.

The official ``assemblyline-client`` is built on ``requests`` and is 100%
synchronous, while the MCP server runs in an asyncio event loop. Every call is
therefore offloaded with ``asyncio.to_thread``. A single ``requests.Session`` is
shared by the client and is not guaranteed thread-safe, so calls are serialized
through an ``asyncio.Lock``.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, TypeVar

from assemblyline_client import get_client

from assemblyline_mcp.errors import ClientError, to_tool_error

if TYPE_CHECKING:
    from assemblyline_mcp.config import Settings

T = TypeVar("T")


class AsyncALClient:
    """Thread-offloaded, serialized wrapper over a synchronous AssemblyLine client."""

    def __init__(self, raw: Any, settings: Settings) -> None:
        self._raw = raw
        self._settings = settings
        self._lock = asyncio.Lock()
        self._thresholds: dict[str, int] | None = None

    # -- construction ------------------------------------------------------- #
    @classmethod
    async def create(cls, settings: Settings) -> AsyncALClient:
        """Validate settings and build a connected client (does the handshake)."""
        settings.validate_connection()
        raw = await asyncio.to_thread(cls._build, settings)
        return cls(raw, settings)

    @staticmethod
    def _build(settings: Settings) -> Any:
        return get_client(
            settings.base_url,
            verify=settings.verify_ssl,
            timeout=settings.timeout,
            retries=settings.retries,
            **settings.auth_kwargs(),
        )

    # -- accessors ---------------------------------------------------------- #
    @property
    def raw(self) -> Any:
        """The underlying synchronous AssemblyLine client."""
        return self._raw

    @property
    def settings(self) -> Settings:
        return self._settings

    @property
    def current_user(self) -> str | None:
        return getattr(self._raw, "current_user", None)

    # -- call dispatch ------------------------------------------------------ #
    async def run(self, func: Callable[[Any], T]) -> T:
        """Run ``func(raw_client)`` in a worker thread, mapping client errors.

        ``ClientError`` is translated to a ``ToolError`` (its message is shown to
        the MCP client); any other exception propagates and is masked by FastMCP
        when ``mask_error_details`` is enabled.
        """
        async with self._lock:
            try:
                return await asyncio.to_thread(func, self._raw)
            except ClientError as exc:
                raise to_tool_error(exc) from exc

    async def verdict_thresholds(self) -> dict[str, int]:
        """Verdict score thresholds for this deployment (cached; AL defaults on failure)."""
        if self._thresholds is None:
            from assemblyline_mcp.digest import DEFAULT_THRESHOLDS

            thresholds = dict(DEFAULT_THRESHOLDS)
            try:
                # AssemblyLine's help/configuration is a FLAT dotted-key map.
                config = await self.run(lambda c: c.help.configuration()) or {}
                for key in thresholds:
                    val = config.get(f"submission.verdicts.{key}")
                    if isinstance(val, bool):
                        continue
                    if isinstance(val, int):
                        thresholds[key] = val
            except Exception:  # thresholds are best-effort; AL defaults are fine
                pass
            self._thresholds = thresholds
        return self._thresholds

    async def aclose(self) -> None:
        """Close the underlying HTTP session (best effort)."""

        def _close(raw: Any) -> None:
            connection = getattr(raw, "_connection", None)
            session = getattr(connection, "session", None)
            if session is not None:
                session.close()

        with contextlib.suppress(Exception):  # pragma: no cover - best-effort cleanup
            await asyncio.to_thread(_close, self._raw)
