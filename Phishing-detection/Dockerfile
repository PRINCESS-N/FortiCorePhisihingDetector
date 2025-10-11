# Build stage
FROM golang:1.23 AS builder
WORKDIR /app

# Cache deps
COPY go.mod .
# go.sum may not exist; ignore if absent
RUN --mount=type=cache,target=/go/pkg/mod go mod download || true

# Copy source
COPY . .

# Build backend binary
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -o /out/backend ./cmd/backend

# Runtime stage
FROM gcr.io/distroless/static:nonroot
WORKDIR /app

# Copy binary and static assets
COPY --from=builder /out/backend /app/backend
COPY backend/static /app/backend/static

# Expose
EXPOSE 8080

# Environment defaults (override in runtime)
ENV BACKEND_ADDR=:8080

USER nonroot:nonroot
ENTRYPOINT ["/app/backend"]
