# Project Rules — CTEM Platform (v2)

## Python Package Management (`uv`)
- Always use **`uv`** (`ghcr.io/astral-sh/uv`, `uv sync`, `uv run`, `uv add`, `uv pip`) as the Python package and environment manager for `api/` and `worker/`.
- Define all Python dependencies in `pyproject.toml` (with `[dependency-groups]` for dev dependencies) rather than `requirements.txt`.
- In Dockerfiles for Python services (`api/Dockerfile`, `worker/Dockerfile`), install `uv` via `COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/` and install dependencies using `uv`.
