#!/usr/bin/env sh
set -e

echo "[CTEM API] Running Alembic database migrations..."
alembic upgrade head

echo "[CTEM API] Starting FastAPI server on ${API_HOST:-0.0.0.0}:${API_PORT:-8000}..."
exec uvicorn app.main:app --host "${API_HOST:-0.0.0.0}" --port "${API_PORT:-8000}"
