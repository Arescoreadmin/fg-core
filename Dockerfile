# syntax=docker/dockerfile:1

########################################
# Base builder image
########################################
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=on \
    PIP_NO_CACHE_DIR=on

WORKDIR /app

# System deps (gcc for any native wheels, curl for health/debug if needed)
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential curl && \
    rm -rf /var/lib/apt/lists/*

# Install Python deps
# Adjust if you’re using poetry/uv; this assumes requirements.txt in repo root.
COPY requirements-shared.txt requirements.txt constraints.txt ./
RUN pip install -c constraints.txt --prefix=/install -r requirements.txt

# Filter source in an intermediate stage: deleting after a runtime COPY would
# leave migrator bytes in the final image's lower layers. API/identity-worker
# closures and these exact exclusions are pinned by test_migrator_image_spec.py.
FROM builder AS runtime-source
COPY . /app
# BEGIN migrator-only runtime exclusions
RUN rm /app/api/schema_migrator.py \
       /app/api/release_attestation_commands.py \
       /app/api/release_continuity.py \
       /app/api/release_anchor.py \
       /app/api/release_anchor_s3.py \
       /app/api/release_register_dynamodb.py
# END migrator-only runtime exclusions

########################################
# Runtime image
########################################
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=on \
    PIP_NO_CACHE_DIR=on

WORKDIR /app

# Create unprivileged user
RUN useradd -m frostgate
# Copy installed deps from builder
COPY --from=builder /install /usr/local

# Copy filtered app code; no migrator source enters a runtime image layer.
COPY --from=runtime-source /app /app
# Normalize permissions that may be incorrect when building from a local upload
# (railway up, docker build .) rather than a fresh git clone. git only tracks
# the executable bit so local umask anomalies can produce 0600 files that are
# unreadable by the unprivileged frostgate user.
RUN find /app -type f -not -executable -exec chmod 644 {} + && \
    find /app -type d -exec chmod 755 {} +
RUN mkdir -p /var/lib/frostgate/pycache /var/lib/frostgate/state /var/lib/frostgate/agent_queue \
        /app/state /app/models \
 && chown -R frostgate:frostgate /var/lib/frostgate /app/state /app/models
ENV PYTHONPYCACHEPREFIX=/var/lib/frostgate/pycache
# Default envs; override in real deployments
ENV FG_ENV=prod \
    FG_STATE_DIR=/var/lib/frostgate/state \
    FG_RING_STATE_DIR=/app/state \
    FG_RING_MODEL_DIR=/app/models \
    FROSTGATE_ENFORCEMENT_MODE=block \
    FROSTGATE_LOG_LEVEL=INFO

EXPOSE 8080

# Switch to unprivileged user BEFORE defining CMD
# This ensures the process runs as non-root from the start
USER frostgate

# Healthcheck for orchestrators
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD \
  curl -fsS http://127.0.0.1:8080/health || exit 1

# Use uvicorn as the entrypoint (runs as frostgate user)
CMD ["python", "-m", "uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8080"]
