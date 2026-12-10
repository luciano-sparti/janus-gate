# syntax=docker/dockerfile:1

# Stage 1: Build wheel in isolated builder stage
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY janus ./janus

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip setuptools \
    && /opt/venv/bin/pip install . \
    && /opt/venv/bin/pip uninstall -y pip setuptools wheel || true

# Stage 2: Hardened non-root runtime image
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

LABEL org.opencontainers.image.title="Janus" \
      org.opencontainers.image.description="Policy-as-Code & CI/CD Security Gate. Nothing crosses the pipeline unchecked." \
      org.opencontainers.image.source="https://github.com/luciano-sparti/janus-gate" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* /usr/local/lib/python3.12/site-packages/setuptools* /usr/local/lib/python3.12/site-packages/pip* \
    && groupadd --gid 65532 janus \
    && useradd --uid 65532 --gid 65532 --shell /usr/sbin/nologin --no-create-home janus \
    && mkdir -p /workspace \
    && chown janus:janus /workspace

COPY --from=builder --chown=65532:65532 /opt/venv /opt/venv

WORKDIR /workspace
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["janus", "--version"]

ENTRYPOINT ["janus"]
CMD ["gate", "/workspace"]
