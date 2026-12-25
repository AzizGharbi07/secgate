# syntax=docker/dockerfile:1.7
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/secgate ./cmd/secgate

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/secgate /secgate
USER 65532:65532
EXPOSE 8090
ENTRYPOINT ["/secgate"]
