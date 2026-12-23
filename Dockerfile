# syntax=docker/dockerfile:1

# Run the Go toolchain natively; cross-compile instead of running it under QEMU.
FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

RUN apk add --no-cache ca-certificates

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /psh ./cmd/psh

FROM scratch

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /psh /psh

EXPOSE 8443

ENV PSH_HOST=0.0.0.0 \
    PSH_PORT=8443 \
    PSH_AUTO_CERTS=true

ENTRYPOINT ["/psh"]
