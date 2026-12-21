# Build stage
FROM golang:1.25.7-alpine AS builder

WORKDIR /app

# Install dependencies
COPY go.mod go.sum ./
RUN go mod download

# Copy source code
COPY . .

# Build static binaries
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /app/bin/server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /app/bin/worker ./cmd/worker
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /app/bin/migrate ./cmd/migrate

# Final stage
FROM alpine:3.21

WORKDIR /app

# Install CA certificates and timezone data, and create non-root user (UID 1000)
RUN apk --no-cache add ca-certificates tzdata && \
    addgroup -g 1000 kael && \
    adduser -u 1000 -G kael -D -H kael

# Copy binaries and migrations (never bake .keys or .env into image layers)
COPY --from=builder /app/bin/server /app/server
COPY --from=builder /app/bin/worker /app/worker
COPY --from=builder /app/bin/migrate /app/migrate
COPY --from=builder /app/migrations /app/migrations

USER kael:kael

EXPOSE 8080

CMD ["/app/server"]
