# Multi-stage hardened non-root image for FastAPI inspection engine & worker
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY backend/pyproject.toml ./pyproject.toml
COPY backend/app ./app

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Non-root unprivileged runtime user (uid/gid 10001)
RUN groupadd --gid 10001 zombieapi \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin zombieapi

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY backend/app /app/app
COPY backend/alembic.ini /app/alembic.ini
COPY backend/alembic /app/alembic
COPY infra /app/infra
COPY scripts /app/scripts

RUN chown -R zombieapi:zombieapi /app

USER 10001:10001
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
