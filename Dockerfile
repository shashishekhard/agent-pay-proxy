FROM golang:1.24-alpine AS builder
WORKDIR /app
COPY go.mod go.sum* ./
COPY . .
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -o /agent-pay-proxy ./cmd/proxy

FROM gcr.io/distroless/static-debian12
COPY --from=builder /agent-pay-proxy /agent-pay-proxy
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/agent-pay-proxy"]
