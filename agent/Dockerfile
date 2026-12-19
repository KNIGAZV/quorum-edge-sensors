# syntax=docker/dockerfile:1
#
# Quorum edge sensor agent - one image for linux/amd64 and linux/arm64.
# Builds without root, SSH keys or server secrets. Xray and Hysteria are only
# used as isolated client processes for VPN-path checks.
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t edge-sensor:0.1.0 .
#
FROM python:3.12-slim

ARG TARGETARCH
# Pinned upstream releases (checked 2026-12-19). Override with --build-arg.
ARG XRAY_VERSION=26.11.9
ARG XRAY_SHA256_AMD64=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
ARG XRAY_SHA256_ARM64=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
ARG HYSTERIA_VERSION=2.14.1
ARG HYSTERIA_SHA256_AMD64=365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115
ARG HYSTERIA_SHA256_ARM64=01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

# Xray-core: official static binary from the XTLS release page.
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${arch}" in \
      amd64) asset="Xray-linux-64.zip";     sha="${XRAY_SHA256_AMD64}" ;; \
      arm64) asset="Xray-linux-arm64-v8a.zip"; sha="${XRAY_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH=${arch}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 -o /tmp/xray.zip \
      "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${asset}"; \
    echo "${sha}  /tmp/xray.zip" | sha256sum -c -; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/xray.zip').extract('xray', '/usr/local/bin')"; \
    chmod 0755 /usr/local/bin/xray; \
    rm -f /tmp/xray.zip

# Hysteria 2: official static binary (repository moved to HyNetworks).
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${arch}" in \
      amd64) asset="hysteria-linux-amd64"; sha="${HYSTERIA_SHA256_AMD64}" ;; \
      arm64) asset="hysteria-linux-arm64"; sha="${HYSTERIA_SHA256_ARM64}" ;; \
      *) echo "unsupported TARGETARCH=${arch}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --retry 3 -o /usr/local/bin/hysteria \
      "https://github.com/HyNetworks/hysteria/releases/download/app/v${HYSTERIA_VERSION}/${asset}"; \
    echo "${sha}  /usr/local/bin/hysteria" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/hysteria

# Unprivileged runtime user (UID/GID 10001). No SSH keys, no root login.
RUN groupadd --gid 10001 sensor \
 && useradd --uid 10001 --gid 10001 --no-create-home \
      --home-dir /nonexistent --shell /usr/sbin/nologin sensor \
 && install -d -o sensor -g sensor -m 0750 /var/lib/edge-sensor \
 && install -d -o root -g sensor -m 0750 /etc/edge-sensor

WORKDIR /app
COPY sensor_agent /app/sensor_agent

USER sensor

ENTRYPOINT ["python3", "-m", "sensor_agent.runner"]
