# syntax=docker/dockerfile:1.7
FROM python:3.12-slim

ARG TARGETARCH=amd64
ARG SOPS_VERSION=3.9.4
ARG SOPS_SHA256_AMD64=368c16b2522911a14a441f7f05c84514e0410953c7b6a1545721a8e437673322
ARG SOPS_SHA256_ARM64=10754a82a457b42718f3309d81160f07f57f8266c550b211343a6d376c44332a
ARG ANSIBLE_CORE_VERSION=2.21.5
ARG TRUENAS_API_CLIENT_REF=TS-25.10.7
ARG COMMUNITY_SOPS_VERSION=2.0.5

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections \
    SURGAT_CONFIG=/etc/surgat/surgat.toml \
    SURGAT_DATA_DIR=/var/lib/surgat \
    SURGAT_HOST=0.0.0.0 \
    SURGAT_PORT=8080

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
      openssh-client \
    && rm -rf /var/lib/apt/lists/*

# Install pinned sops binary with SHA-256 verification
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) SOPS_SHA="${SOPS_SHA256_AMD64}" ;; \
      arm64) SOPS_SHA="${SOPS_SHA256_ARM64}" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /usr/local/bin/sops \
      "https://github.com/getsops/sops/releases/download/v${SOPS_VERSION}/sops-v${SOPS_VERSION}.linux.${TARGETARCH}"; \
    echo "${SOPS_SHA}  /usr/local/bin/sops" | sha256sum -c -; \
    chmod 0755 /usr/local/bin/sops

# Install uv, pinned ansible-core, pinned truenas_api_client (TS-25.10.7 avoids SCRAM default),
# and pre-install community.sops into /usr/share/ansible/collections for offline deploys.
RUN pip install --no-cache-dir \
      uv \
      "ansible-core==${ANSIBLE_CORE_VERSION}" \
      "truenas_api_client @ git+https://github.com/truenas/api_client.git@${TRUENAS_API_CLIENT_REF}" \
    && mkdir -p /usr/share/ansible/collections \
    && ansible-galaxy collection install \
         "community.sops:==${COMMUNITY_SOPS_VERSION}" \
         -p /usr/share/ansible/collections

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY web ./web

RUN uv pip install --system --no-cache --no-deps . \
    && uv export --frozen --no-dev --no-emit-project -o /tmp/req.txt \
    && pip install --no-cache-dir -r /tmp/req.txt \
    && rm -f /tmp/req.txt

RUN useradd --system --uid 10001 --create-home --home-dir /home/surgat surgat \
    && mkdir -p /var/lib/surgat /etc/surgat \
    && chown -R surgat:surgat /var/lib/surgat /etc/surgat /app

USER surgat
VOLUME ["/var/lib/surgat"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

ENTRYPOINT ["surgat", "serve", "--web-dir", "/app/web"]
