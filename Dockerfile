# ──────────────────────────────────────────────────────────────
# Stage 1: Build & install CLI tools
# ──────────────────────────────────────────────────────────────
FROM golang:1.24-alpine AS tools

# Install git (for 'go install') and ca-certs (for HTTPS)
RUN apk add --no-cache git ca-certificates

# Ensure Go modules on & binaries go to /usr/local/bin
ENV GO111MODULE=on \
    GOPROXY="https://proxy.golang.org" \
    GOBIN="/usr/local/bin"

# Install your subdomain discovery tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/tomnomnom/assetfinder@latest \
 && go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
 && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
 && go install github.com/owasp-amass/amass/v3/...@master \
 && wget -qO /usr/local/bin/findomain https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux \
 && chmod +x /usr/local/bin/findomain \
 && pip3 install --break-system-packages sublist3r || true

# ──────────────────────────────────────────────────────────────
# Stage 2: Compile your Go application
# ──────────────────────────────────────────────────────────────
FROM golang:1.24-alpine AS builder

# Build dependencies
RUN apk add --no-cache gcc musl-dev sqlite-dev ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

# Copy in your app’s source
COPY . .

# Build with CGO (for SQLite), producing a static bin
RUN CGO_ENABLED=1 GOOS=linux go build -a -installsuffix cgo -o substreamer ./cmd/substreamer/

# ──────────────────────────────────────────────────────────────
# Stage 3: Final runtime image
# ──────────────────────────────────────────────────────────────
FROM alpine:latest

# Runtime deps: SQLite and CA certs
RUN apk add --no-cache sqlite ca-certificates curl

# Create non-root user
RUN addgroup -g 1001 appgroup \
 && adduser -u 1001 -G appgroup -s /bin/sh -D appuser

USER appuser
WORKDIR /app

# Copy the compiled binary and web assets
COPY --from=builder /src/substreamer /usr/local/bin/substreamer
COPY --from=builder /src/web ./web

# Copy in the pre-built tools
COPY --from=tools /usr/local/bin /usr/local/bin

# Create data directory for SQLite DB (will be mounted)
RUN mkdir -p /app/data

# Expose port and set default envs
EXPOSE 8080
ENV PORT=8080 \
    GIN_MODE=release \
    DB_PATH=/app/data/scans.db

# Healthcheck (optional)
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
  CMD curl --fail http://localhost:8080/ || exit 1

# Default command
ENTRYPOINT [ "substreamer" ]
