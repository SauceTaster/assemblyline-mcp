# syntax=docker/dockerfile:1
# Pure-Python image — builds natively for linux/amd64 and linux/arm64 (Apple Silicon).

############################## builder ##############################
FROM python:3.12-slim AS builder

# Pin the uv binary from Astral's published image.
COPY --from=ghcr.io/astral-sh/uv:0.11.12 /uv /uvx /usr/local/bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app

# 1) Install dependencies only — cached unless the lockfile changes.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --frozen --no-install-project --no-dev

# 2) Install the project itself.
COPY . /app
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev

############################## runtime ##############################
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/SauceTaster/assemblyline-mcp" \
      org.opencontainers.image.description="MCP server for AssemblyLine 4" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.SauceTaster/assemblyline-mcp"

RUN useradd --create-home --uid 10001 app
COPY --from=builder --chown=app:app /app /app
ENV PATH="/app/.venv/bin:$PATH"
USER app
WORKDIR /app

EXPOSE 8000

# Healthcheck validates configuration + AssemblyLine connectivity (no mutations).
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["assemblyline-mcp", "doctor"]

# Default: stdio. Override the command for the http transport (see docker-compose.e2e.yml).
ENTRYPOINT ["assemblyline-mcp"]
CMD ["serve", "--transport", "stdio"]
