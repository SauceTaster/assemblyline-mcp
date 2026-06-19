# Contributing

Thanks for your interest in improving `assemblyline-mcp`!

## Development setup

You need [uv](https://docs.astral.sh/uv/). Python is provisioned automatically.

```bash
git clone https://github.com/SauceTaster/assemblyline-mcp
cd assemblyline-mcp
uv sync                       # creates .venv (Python 3.12) with all dev deps
uv run pre-commit install     # optional: format/lint on commit
```

## The development loop

```bash
uv run ruff check .            # lint
uv run ruff format .           # format
uv run mypy                    # type-check
uv run pytest                  # unit + integration + e2e (mock-backed)
uv run assemblyline-mcp selftest   # shippable e2e diagnostic
```

All of the above must pass before a PR can merge (CI enforces it across
Linux/macOS/Windows and Python 3.10–3.13).

## How the tests work

There is **no live AssemblyLine** in the test suite. Instead,
`assemblyline_mcp.mock_al` is a faithful Starlette mock of the AssemblyLine v4
REST API, served by a real uvicorn socket so the genuine `assemblyline-client`
connects to it (the client uses `requests`, so an in-process ASGI transport is
not enough). Layers:

- `tests/unit` — pure logic, no network.
- `tests/integration` — in-memory FastMCP `Client` → real tools → mock AL.
- `tests/e2e` — the server as a subprocess over stdio and streamable-HTTP.
- `tests/real_al` — opt-in; skipped unless `AL_URL_REAL` is set.

### Running against a real AssemblyLine

```bash
export AL_URL_REAL=https://al.example.org
export AL_APIKEY_USER=analyst
export AL_APIKEY=your-keyname:secret
uv run pytest tests/real_al -m real_al
```

## Adding a tool

1. Add the function to the appropriate `src/assemblyline_mcp/tools/*.py` module,
   wrapping the underlying `assemblyline-client` call via `await al(ctx).run(...)`.
2. Pick the right annotation helper (`read` / `write` / `admin`) and tag. Admin /
   destructive tools go in `tools/admin.py` and are gated by `AL_ALLOW_ADMIN`.
3. If the client builds a new endpoint path, add a route to
   `src/assemblyline_mcp/mock_al/app.py` (the permissive catch-all covers most).
4. Add canned arguments for the tool to `src/assemblyline_mcp/selftest.py` and a
   test in `tests/integration`.
5. Run the full loop above; update the README tool table.

## Type checking

CI uses `mypy --strict`. Astral's [`ty`](https://github.com/astral-sh/ty) is a
faster alternative you may use locally (`uvx ty check`).

## Code style

Ruff handles both linting and formatting (line length 120). Do not add `black`
or `isort` — Ruff replaces them.

By contributing you agree that your contributions are licensed under the MIT
License.
