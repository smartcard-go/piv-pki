# syntax=docker/dockerfile:1

FROM golang:1.27 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/piv-pki-server \
    ./cmd/piv-pki-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/piv-pki-server /usr/local/bin/piv-pki-server

VOLUME ["/data"]
EXPOSE 8443 8080

ENTRYPOINT ["/usr/local/bin/piv-pki-server"]
CMD ["--db", "/data/piv-pki.db", "--listen", "0.0.0.0:8443", "--public-listen", ":8080"]
