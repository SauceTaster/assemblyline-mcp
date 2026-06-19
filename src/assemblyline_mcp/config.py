"""Configuration for the AssemblyLine MCP server.

All settings are read from ``AL_``-prefixed environment variables (or a local
``.env`` file). Connection validation is intentionally *lazy*: importing the
package never fails just because credentials are absent, so ``--help``, the
``selftest`` command, and tool discovery (``fastmcp run``) keep working. The
connection requirements are enforced only when a real client is constructed.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

Transport = Literal["stdio", "http"]

logger = logging.getLogger("assemblyline_mcp")


class Settings(BaseSettings):
    """Runtime configuration, populated from ``AL_*`` env vars or ``.env``."""

    model_config = SettingsConfigDict(
        env_prefix="AL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- connection -------------------------------------------------------- #
    url: str | None = Field(
        default=None,
        description="Base URL of the AssemblyLine instance, e.g. https://al.example.org",
    )
    verify_ssl: bool = Field(default=True, description="Verify the AssemblyLine TLS certificate.")
    timeout: float = Field(default=60.0, gt=0, description="Per-request timeout in seconds (never unbounded).")
    retries: int = Field(default=3, ge=0, description="Finite retry count (never RETRY_FOREVER).")

    # --- authentication (provide exactly one identity method) -------------- #
    apikey_user: str | None = Field(default=None, description="Username paired with AL_APIKEY.")
    apikey: str | None = Field(default=None, description="API key secret (the 'keyname:secret' string).")
    username: str | None = Field(default=None, description="Username for password auth.")
    password: str | None = Field(default=None, description="Password for password auth.")

    # --- behaviour --------------------------------------------------------- #
    allow_admin: bool = Field(
        default=False,
        description="Register admin/destructive tools. Off by default for safety.",
    )
    max_download_bytes: int = Field(
        default=10 * 1024 * 1024,
        gt=0,
        description="Maximum size (bytes) returned by al_file_download.",
    )

    # --- transport --------------------------------------------------------- #
    transport: Transport = Field(default="stdio", description="MCP transport: stdio or http.")
    host: str = Field(default="127.0.0.1", description="Bind host for the http transport.")
    port: int = Field(default=8000, ge=1, le=65535, description="Bind port for the http transport.")
    path: str = Field(default="/mcp/", description="URL path for the http transport.")
    allow_insecure_bind: bool = Field(
        default=False,
        description="Permit binding the http transport to a non-loopback address (no built-in auth for read/write tools).",
    )

    # --- diagnostics ------------------------------------------------------- #
    mask_error_details: bool = Field(
        default=True,
        description="Hide internal exception details from clients (only ToolError text is shown).",
    )

    # --- derived helpers --------------------------------------------------- #
    @property
    def base_url(self) -> str | None:
        """The server URL with any trailing slash removed.

        The AssemblyLine client joins paths with ``'/'.join((server, path))``,
        so a trailing slash would produce a double slash and break requests.
        """
        return self.url.rstrip("/") if self.url else None

    def has_auth(self) -> bool:
        """True if a complete credential pair is configured."""
        return bool((self.apikey_user and self.apikey) or (self.username and self.password))

    def auth_kwargs(self) -> dict[str, tuple[str, str]]:
        """Keyword arguments for ``assemblyline_client.get_client``."""
        if self.apikey_user and self.apikey:
            return {"apikey": (self.apikey_user, self.apikey)}
        if self.username and self.password:
            return {"auth": (self.username, self.password)}
        return {}

    def is_loopback_host(self) -> bool:
        """True if ``host`` is a loopback address (or localhost)."""
        if self.host in ("localhost", ""):
            return True
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return False

    def validate_connection(self) -> None:
        """Raise ``ValueError`` if the settings cannot produce a working client."""
        problems: list[str] = []
        if not self.url:
            problems.append("AL_URL is not set")
        if not self.has_auth():
            problems.append("no credentials: set AL_APIKEY_USER + AL_APIKEY, or AL_USERNAME + AL_PASSWORD")
        if problems:
            raise ValueError("AssemblyLine connection is not configured: " + "; ".join(problems))
        if (self.apikey_user and self.apikey) and (self.username and self.password):
            logger.warning(
                "Both AL_APIKEY_* and AL_USERNAME/AL_PASSWORD are set; using the API key "
                "and ignoring the username/password."
            )
