# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /idslite ./cmd/idslite

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /idslite /idslite
ENV IDSLITE_HOST_ROOT=/host
HEALTHCHECK --interval=1m --timeout=15s --start-period=30s CMD ["/idslite", "health"]
ENTRYPOINT ["/idslite"]
CMD ["run"]
