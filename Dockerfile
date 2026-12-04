# syntax=docker/dockerfile:1
# The same Python base is used for both stages. Dependencies are installed
# exclusively from uv.lock; no dependency resolution or source builds.
ARG PYTHON_IMAGE=python:3.12-slim
FROM ghcr.io/astral-sh/uv:0.13.2 AS uv
FROM ${PYTHON_IMAGE} AS python-base
# Apply published Debian security updates even if the official base tag has
# not yet been rebuilt. Rebuild regularly and scan the resulting image.
RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/*

FROM python-base AS builder
COPY --from=uv /uv /uvx /usr/local/bin/
WORKDIR /app
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project --no-build

FROM python-base
# Runtime does not install packages; remove the base image package installer.
RUN python -m pip uninstall -y pip setuptools wheel
RUN groupadd --gid 10001 itflow && \
    useradd --uid 10001 --gid itflow --create-home --shell /usr/sbin/nologin itflow
COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
COPY itflow_mcp_server ./itflow_mcp_server
# Run the checked-out application directly, avoiding an unlocked build backend.
RUN printf '#!/bin/sh\nexec /opt/venv/bin/python -m itflow_mcp_server "$@"\n' > /usr/local/bin/itflow-mcp-server && \
    chmod 0755 /usr/local/bin/itflow-mcp-server
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MCP_HTTP_HOST=0.0.0.0
EXPOSE 8700
USER 10001:10001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8700/health', timeout=4)" || exit 1
CMD ["itflow-mcp-server", "serve-http"]
