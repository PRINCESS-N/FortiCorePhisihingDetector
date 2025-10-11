# Build stage
FROM golang:1.23 AS builder
WORKDIR /app

# Cache deps
COPY go.mod .
# go.sum may not exist; ignore if absent
RUN --mount=type=cache,target=/go/pkg/mod go mod download || true

# Build args forwarded by Docker to match target platform
ARG TARGETOS
ARG TARGETARCH

# Install subfinder binary into /go/bin (pin version; build static; fail build if it fails)
ARG SUBFINDER_VERSION=v2.6.6
RUN echo "Building subfinder for ${TARGETOS}/${TARGETARCH}" \
 && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@${SUBFINDER_VERSION}
# Sanity check
RUN test -x /go/bin/subfinder && /go/bin/subfinder -version || (echo "subfinder install failed" && exit 1)

# Copy source
COPY . .

# Build backend binary for target platform
RUN --mount=type=cache,target=/go/pkg/mod \
    echo "Building backend for ${TARGETOS}/${TARGETARCH}" \
 && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -o /out/backend ./cmd/backend

# Runtime stage (Debian slim to ensure glibc compatibility)
FROM debian:bookworm-slim
WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata whois netbase \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 65532 -r -s /usr/sbin/nologin nonroot

# Copy backend, static assets, and subfinder
COPY --from=builder /out/backend /app/backend
COPY backend/static /app/static
COPY --from=builder /go/bin/subfinder /app/subfinder
RUN chmod +x /app/subfinder

# Expose
EXPOSE 8080

# Environment defaults (override in runtime)
ENV BACKEND_ADDR=:8080 \
    SUBFINDER_PATH=/app/subfinder \
    SUBFINDER_TIMEOUT=20s

USER nonroot
ENTRYPOINT ["/app/backend"]
