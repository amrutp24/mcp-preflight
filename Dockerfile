# Multi-stage static build for running mcp-preflight as a Kubernetes / ECS sidecar proxy.
FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mcp-preflight ./cmd/mcp-preflight

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/mcp-preflight /usr/local/bin/mcp-preflight
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/mcp-preflight"]
