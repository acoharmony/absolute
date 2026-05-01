FROM python:3.13-alpine

# uv is the only build-time install; everything else is project-managed.
COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /usr/local/bin/uv

# All probes use the Python stdlib (socket, ssl, urllib). No apk packages needed.
RUN adduser -D -u 10001 probe

WORKDIR /app

# Pre-resolve and cache the marimo environment at build time so runtime is offline.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# Notebook + KB reference are baked in — never mutated at runtime.
COPY notebook.py article.md ./
RUN chown -R probe:probe /app

USER probe

# Point urllib/ssl/httpx at certifi's bundle (alpine has none by default).
ENV PATH="/app/.venv/bin:${PATH}" \
    SSL_CERT_FILE=/app/.venv/lib/python3.13/site-packages/certifi/cacert.pem \
    REQUESTS_CA_BUNDLE=/app/.venv/lib/python3.13/site-packages/certifi/cacert.pem \
    HOME=/home/probe

EXPOSE 2718

# Run marimo directly from the baked-in venv — no uv, no cache writes at runtime.
# `marimo run` serves the notebook read-only (no editing, no code mutation).
ENTRYPOINT ["/app/.venv/bin/marimo", "run", "notebook.py", \
    "--host", "0.0.0.0", "--port", "2718", "--headless"]
