# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Agentic analysis layer**: `al_analyze` (submit + bounded wait + verdict digest),
  `al_submission_digest`, `al_submission_iocs`, and `al_find_related` (indicator
  pivot) — turning raw AssemblyLine output into a verdict, flagged services,
  heuristics, AV hits, network IOCs, and children.
- **Guided MCP prompts** shipped in the server (`triage_file`, `investigate_hash`,
  `review_alert`) that encode the triage workflow and scoring semantics — no skill
  install required.
- Optional companion **Agent Skill** under `skills/assemblyline-triage/`.

## [0.1.0] - 2026-06-18

### Added

- Initial release: a FastMCP 3.x server wrapping the official
  `assemblyline-client` for AssemblyLine 4.
- 45 read/write tools across submission, search, files/results, alerts, and
  system/help, plus 12 admin/destructive tools gated behind `AL_ALLOW_ADMIN`.
- `stdio` and streamable-HTTP transports. The HTTP transport refuses to bind a
  non-loopback host unless `AL_ALLOW_INSECURE_BIND=true` (it has no built-in auth
  for read/write tools); admin tools additionally require an `admin` scope.
- Built-in `selftest` and `doctor` CLI subcommands.
- Faithful in-package mock AssemblyLine server powering an offline, arch-agnostic
  end-to-end test suite, plus an opt-in real-AssemblyLine suite.
- Packaging for `uvx`, a multi-arch Docker image, and an MCP registry manifest.

[Unreleased]: https://github.com/SauceTaster/assemblyline-mcp/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SauceTaster/assemblyline-mcp/releases/tag/v0.1.0
