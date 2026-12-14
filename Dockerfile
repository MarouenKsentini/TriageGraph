# syntax=docker/dockerfile:1
# TriageGraph image: the deterministic triage CLI, no lab, no keys, no network at run time.
#   docker build -t triagegraph:0.1.0 .
#   docker run --rm triagegraph:0.1.0 tests/fixtures/zap_extract.json
#   docker run --rm -v "%cd%/data:/app/data:ro" triagegraph:0.1.0 data/zap_juiceshop.json

FROM ghcr.io/astral-sh/uv:0.12 AS uv

FROM python:3.11-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy
COPY --from=uv /uv /uvx /bin/
WORKDIR /app

# 1. dependencies only: this layer is cached until uv.lock changes
COPY pyproject.toml uv.lock .python-version ./
COPY README.md ./
RUN uv sync --frozen --no-dev --no-install-project

# 2. the package itself
COPY src ./src
RUN uv sync --frozen --no-dev

ENV PATH="/app/.venv/bin:$PATH"

# non-root, read-only friendly
RUN useradd --create-home --uid 10001 triagegraph \
 && mkdir -p /app/data && chown -R triagegraph:triagegraph /app
USER triagegraph

COPY --chown=triagegraph:triagegraph tests/fixtures ./tests/fixtures

ENTRYPOINT ["python", "-m", "triagegraph.cli"]
CMD ["tests/fixtures/zap_extract.json"]
