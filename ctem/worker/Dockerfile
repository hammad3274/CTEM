FROM ctem-api:latest

WORKDIR /app

COPY pyproject.toml ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --system -v -r pyproject.toml

COPY . .

ENTRYPOINT []
CMD ["celery", "-A", "celery_app:celery_app", "worker", "--beat", "--loglevel=info"]
