# Build stage
FROM golang:1.26-alpine AS builder

WORKDIR /app

# Stdlib only: no dependencies to download
COPY go.mod main.go ./

# Static binary
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o clamav-exporter .

# Runtime stage
FROM alpine:3.24

# Create a non-root user and group
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app

# Copy the binary from builder and set ownership
COPY --from=builder --chown=appuser:appgroup /app/clamav-exporter .

# Switch to non-root user
USER appuser

# Expose exporter port
EXPOSE 9810

# Run the service
CMD ["./clamav-exporter"]
