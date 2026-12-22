# PQSee in a small container, for Docker, Podman, Apptainer, MikroTik and NAS systems.
# PQSEE_SOURCE=release (the published image) downloads the release binary.
# PQSEE_SOURCE=local copies a static Linux `pqsee` from the build context,
# so the release workflow can test the image before the release exists.
ARG PQSEE_SOURCE=release

FROM alpine:3 AS base
# `pqsee contribute` sends its report and looks up IPinfo with curl.
RUN apk add --no-cache ca-certificates curl

FROM base AS release
ARG PQSEE_VERSION=v0.3.17
ARG PQSEE_REPO=ncsa/pqsee
ARG TARGETARCH
# The static binary for the target processor, checked against SHA256SUMS.
RUN set -eu; \
    VER="${PQSEE_VERSION#v}"; \
    case "${TARGETARCH}" in \
      amd64) ARCH=Linux-x86_64 ;; \
      arm64) ARCH=Linux-aarch64 ;; \
      arm) ARCH=Router-armv7 ;; \
      riscv64 | ppc64le | s390x) ARCH="Linux-${TARGETARCH}" ;; \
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
WORKDIR /data
ENTRYPOINT ["pqsee"]
CMD ["--help"]
