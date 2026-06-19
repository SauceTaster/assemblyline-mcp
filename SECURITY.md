# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities **privately** via GitHub's
[Security Advisories](https://github.com/SauceTaster/assemblyline-mcp/security/advisories/new)
("Report a vulnerability"). Do not open a public issue for security problems.

We aim to acknowledge reports within 72 hours and to provide a remediation
timeline after triage.

## Scope and design notes

This server brokers access to an AssemblyLine instance, which handles potentially
malicious files. Security-relevant design decisions:

- **Credentials** are read only from `AL_*` environment variables and are never
  logged. `AL_MASK_ERROR_DETAILS` (default `true`) prevents internal exception
  details from leaking to MCP clients.
- **Destructive/admin tools** (deletes, workflow runs, user/service/system
  management) are **not registered** unless `AL_ALLOW_ADMIN=true`. On the HTTP
  transport they additionally require an `admin`-scoped token.
- **The HTTP transport has no built-in authentication for read/write tools** —
  only admin-tagged tools are scope-gated. The server refuses to bind a
  non-loopback host unless `AL_ALLOW_INSECURE_BIND=true`. Before binding to a
  routable address, put an auth-enforcing reverse proxy or a FastMCP
  `AuthProvider` in front of it. `stdio` (the default) is unaffected.
- **Samples are never executed.** `al_file_download` returns base64-encoded bytes
  only, capped at `AL_MAX_DOWNLOAD_BYTES`.
- **TLS** verification is on by default (`AL_VERIFY_SSL=true`); request timeouts
  and retries are always finite.

## Handling malware

Treat any bytes returned by `al_file_download` as potentially malicious. Do not
decode and execute them. When filing issues, never attach real samples.

## Supported versions

The latest released version receives security updates.
