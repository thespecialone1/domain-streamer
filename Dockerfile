# Multi-stage build for optimized production image
FROM golang:1.24-alpine AS builder

# Install build dependencies
RUN apk add --no-cache git gcc musl-dev sqlite-dev ca-certificates wget python3 py3-pip

# Set working directory
WORKDIR /app

# Copy go mod files first for better caching
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=1 GOOS=linux go build -a -installsuffix cgo -o substreamer ./cmd/substreamer/

# Production stage
FROM alpine:latest

# Install runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    git \
    wget \
    curl \
    python3 \
    py3-pip \
    sqlite \
    && rm -rf /var/cache/apk/*

# Install Go (needed for tool installations)
RUN wget https://go.dev/dl/go1.24.0.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go1.24.0.linux-amd64.tar.gz \
    && rm go1.24.0.linux-amd64.tar.gz

# Set Go environment
ENV PATH="/usr/local/go/bin:${PATH}"
ENV GOPATH="/go"
ENV GOBIN="/usr/local/bin"

# Create app user for security
RUN addgroup -g 1001 appgroup && \
    adduser -u 1001 -G appgroup -s /bin/sh -D appuser

# Create necessary directories
RUN mkdir -p /app/web /app/data /go && \
    chown -R appuser:appgroup /app /go

# Install subdomain discovery tools
USER appuser
WORKDIR /tmp

# Install Go-based tools
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/tomnomnom/assetfinder@latest && \
    go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# Install Amass (optional, slower build)
RUN go install -v github.com/OWASP/Amass/v3/...@master || echo "Amass installation failed, continuing..."

# Install Findomain
USER root
RUN wget -q https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux -O /usr/local/bin/findomain && \
    chmod +x /usr/local/bin/findomain || echo "Findomain installation failed, continuing..."

# Install Python tools (optional)
RUN pip3 install --break-system-packages sublist3r || echo "Sublist3r installation failed, continuing..."

# Switch back to app user
USER appuser
WORKDIR /app

# Copy built application
COPY --from=builder /app/substreamer .
COPY --from=builder /app/web ./web/

# Copy configuration files if any
COPY --from=builder /app/README.md* ./

# Create data directory for SQLite database
RUN mkdir -p data

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/api/debug/tools || exit 1

# Expose port
EXPOSE 8080

# Set environment variables
ENV GIN_MODE=release
ENV PORT=8080
ENV DB_PATH=/app/data/scans.db

# Run the application
CMD ["./substreamer"]