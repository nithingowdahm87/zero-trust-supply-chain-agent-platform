# syntax=docker/dockerfile:1
# Multi-stage hardened build for the zero-dependency Go stdlib demo AI-agent workload.
# Base images are pinned to verified OCI index digests (resolved 2026-12-18).

# golang:1.26.12-alpine
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

WORKDIR /src

# Copy module definition first to leverage Docker layer caching.
COPY go.mod ./
RUN go mod verify

COPY cmd/ ./cmd/
COPY internal/ ./internal/

# Build a static, stripped, reproducible binary with zero CGO dependencies.
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/agent ./cmd/agent

# gcr.io/distroless/static-debian13:nonroot (UID/GID 65532:65532, no shell/package manager)
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.title="zero-trust-demo-agent" \
      org.opencontainers.image.description="Minimal zero-dependency Go stdlib AI-agent workload for supply-chain and sandbox verification" \
      org.opencontainers.image.source="https://github.com/nithingowdahm87/zero-trust-supply-chain-agent-platform" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder --chown=65532:65532 /out/agent /agent

# Distroless static contains no shell or curl binary; Kubernetes HTTP probes
# against /healthz and /readyz enforce liveness and readiness at runtime.
USER 65532:65532

EXPOSE 8443

ENTRYPOINT ["/agent"]
