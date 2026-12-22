# PQSEE_SOURCE=release (the published image) downloads the release binary.
# PQSEE_SOURCE=local copies a static Linux `pqsee` from the build context,
# so the release workflow can test the image before the release exists.
ARG PQSEE_SOURCE=release

FROM debian:bookworm-slim AS base
# pqsee sends its report and looks up IPinfo with /usr/bin/curl.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
    && rm -rf /var/lib/apt/lists/*

FROM base AS release
ARG PQSEE_VERSION=v0.3.14
ARG PQSEE_REPO=ncsa/pqsee
ARG TARGETARCH
# The static Linux release binary for the target architecture, checked
# against the release's SHA256SUMS.
RUN set -eu; \
    VER="${PQSEE_VERSION#v}"; \
    case "${TARGETARCH}" in \
      amd64) ARCH="Linux-x86_64" ;; \
      arm64) ARCH="Linux-aarch64" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    BIN="pqsee-${VER}-${ARCH}"; \
    BASE="https://github.com/${PQSEE_REPO}/releases/download/v${VER}"; \
    cd /tmp; \
    curl -fsSLO "${BASE}/${BIN}"; \
    curl -fsSLO "${BASE}/SHA256SUMS"; \
    grep " ${BIN}\$" SHA256SUMS | sha256sum -c -; \
    install -m 0755 "${BIN}" /usr/local/bin/pqsee; \
    rm -f "${BIN}" SHA256SUMS

FROM base AS local
COPY --chmod=0755 pqsee /usr/local/bin/pqsee

FROM ${PQSEE_SOURCE}
RUN pqsee --version
COPY --chmod=0755 agent.sh /usr/local/bin/agent.sh
ENTRYPOINT ["/usr/local/bin/agent.sh"]
