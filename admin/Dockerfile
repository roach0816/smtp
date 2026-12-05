# syntax=docker/dockerfile:1.7
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/smtp-admin ./cmd/smtp-admin

# Reusing the Postfix base gives the sidecar postqueue/postsuper while sharing
# almost all runtime layers already present on the node.
FROM boky/postfix:5.1.0
ARG VERSION=dev
LABEL org.opencontainers.image.source="https://github.com/roach0816/smtp"
LABEL org.opencontainers.image.description="Lightweight local administration UI for the SMTP relay"
LABEL org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/smtp-admin /usr/local/bin/smtp-admin
ENTRYPOINT ["/tini", "--"]
CMD ["/usr/local/bin/smtp-admin"]
