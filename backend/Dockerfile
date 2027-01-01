# Multi-stage hardened non-root image for FastAPI inspection engine & worker
FROM python:3.15-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY backend/pyproject.toml ./pyproject.toml

# Install dependencies in an isolated cached layer before copying app source.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/python -c "import subprocess, tomllib; deps = tomllib.load(open('pyproject.toml', 'rb'))['project']['dependencies']; subprocess.check_call(['/opt/venv/bin/pip', 'install', *deps])"

FROM python:3.15-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app" \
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
COPY infra/kong /app/infra/kong
COPY scripts/seed-admin.py /app/scripts/seed-admin.py
COPY scripts/verify-audit-chain.py /app/scripts/verify-audit-chain.py

RUN chown -R zombieapi:zombieapi /app

USER 10001:10001
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
