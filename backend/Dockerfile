# syntax=docker/dockerfile:1
# Phantom SOAR backend image (FastAPI API and Celery worker share it).
# Build context is ./backend; the package is installed at /app/backend so
# "backend.main:app" resolves with PYTHONPATH=/app.
#
# Runs as an unprivileged user and needs no writable root filesystem: compose mounts
# volumes/tmpfs only at /app/backend/reports, /app/run and /tmp.
FROM python:3.12.11-slim-bookworm AS dependencies
COPY requirements.lock /tmp/requirements.lock
# The temporary patched Pillow source pin needs a compiler and image libraries.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libjpeg62-turbo-dev zlib1g-dev \
    && python -m venv /opt/phantom \
    && /opt/phantom/bin/pip install --no-cache-dir -r /tmp/requirements.lock

FROM python:3.12.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    HOME=/tmp \
    REPORTS_DIR=/app/backend/reports \
    DATABASE_URL=sqlite:////app/data/phantom_soar.db \
    PATH=/opt/phantom/bin:$PATH

WORKDIR /app

RUN groupadd --system --gid 10001 phantom \
    && useradd --system --uid 10001 --gid phantom --home-dir /app --no-create-home \
       --shell /usr/sbin/nologin phantom

RUN apt-get update \
    && apt-get install -y --no-install-recommends libjpeg62-turbo zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=dependencies /opt/phantom /opt/phantom

# Application code stays root-owned (read-only for the service user); only these directories are writable:
#   reports  incident / audit PDFs (a volume in compose)
#   data     SQLite file when DATABASE_URL is not set (not used with the bundled Postgres)
#   run      one-time bootstrap admin password file (a volume in compose)
COPY . /app/backend
RUN mkdir -p /app/backend/reports /app/data /app/run \
    && chown phantom:phantom /app/backend/reports /app/data /app/run \
    && chmod 0750 /app/run

USER phantom

EXPOSE 8000

# One process on purpose: login throttling and a few caches live in process memory. Scale the Celery
# worker, not this service (see docker-compose.yml). Migrations run at start-up under a database lock.
CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
