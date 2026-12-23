FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY *.go schema.sql ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/mihomo-trace .

FROM alpine:3.21
RUN apk add --no-cache tzdata
ENV DB_PATH=/data/trace.db

WORKDIR /app
COPY --from=builder /out/mihomo-trace /app/mihomo-trace

EXPOSE 28490
VOLUME ["/data"]
ENTRYPOINT ["/app/mihomo-trace"]
