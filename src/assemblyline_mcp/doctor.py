"""Environment / connectivity diagnostics.

Validates the *real* configuration without mutating anything: checks that the
connection settings are present and that the configured AssemblyLine instance is
reachable (reusing the client's own handshake). Used as the Docker HEALTHCHECK.
"""

from __future__ import annotations

import contextlib

from assemblyline_mcp.config import Settings


def _close_quietly(client: object) -> None:
    """Best-effort close of the AssemblyLine client's HTTP session."""
    connection = getattr(client, "_connection", None)
    session = getattr(connection, "session", None)
    if session is not None:
        with contextlib.suppress(Exception):
            session.close()


def run_doctor() -> int:
    """Print a diagnostic report and return a process exit code (0 = healthy)."""
    settings = Settings()
    checks: list[tuple[str, bool, str]] = []

    checks.append(("AL_URL is set", bool(settings.url), settings.base_url or "(unset)"))

    auth_kind = (
        "API key"
        if (settings.apikey_user and settings.apikey)
        else ("username/password" if (settings.username and settings.password) else "(none)")
    )
    checks.append(("credentials configured", settings.has_auth(), auth_kind))

    reachable = False
    detail = "(not attempted)"
    if settings.url and settings.has_auth():
        try:
            from assemblyline_client import get_client

            client = get_client(
                settings.base_url,
                verify=settings.verify_ssl,
                timeout=settings.timeout,
                retries=settings.retries,
                **settings.auth_kwargs(),
            )
            reachable = True
            detail = f"connected as {getattr(client, 'current_user', 'unknown')!r}"
            _close_quietly(client)
        except Exception as exc:
            detail = str(exc)
    checks.append(("AssemblyLine reachable", reachable, detail))

    checks.append(
        (
            "admin tools",
            True,  # informational only, never fails the healthcheck
            "ENABLED — AL_ALLOW_ADMIN=true" if settings.allow_admin else "disabled (default)",
        )
    )

    width = max(len(name) for name, _, _ in checks)
    print("AssemblyLine MCP doctor\n")
    for name, ok, info in checks:
        mark = "x" if ok else " "
        print(f"  [{mark}] {name:<{width}}  {info}")

    # The first three checks are required; the admin line is informational.
    healthy = all(ok for _, ok, _ in checks[:3])
    print("\nRESULT: " + ("HEALTHY" if healthy else "UNHEALTHY"))
    return 0 if healthy else 1
