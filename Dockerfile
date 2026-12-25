FROM golang:1.27-alpine AS build
RUN apk add --no-cache make
WORKDIR /src
COPY go.mod go.sum ./
COPY . .
RUN make web \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /src/bin/foreversafe-hosted ./cmd/foreversafe-hosted \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /src/bin/foreversafe-server ./cmd/foreversafe-server

FROM alpine:3.25 AS hosted
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S foreversafe \
    && adduser -S -G foreversafe -h /var/lib/foreversafe foreversafe \
    && mkdir -p /var/lib/foreversafe/auth \
    && chown foreversafe:foreversafe /var/lib/foreversafe/auth \
    && chmod 700 /var/lib/foreversafe/auth
COPY --from=build /src/bin/foreversafe-hosted /usr/local/bin/foreversafe-hosted
USER foreversafe
WORKDIR /var/lib/foreversafe
EXPOSE 8080
ENTRYPOINT ["foreversafe-hosted"]
CMD ["-addr", "0.0.0.0:8080", "-auth-dir", "/var/lib/foreversafe/auth"]

FROM alpine:3.25 AS static
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S foreversafe \
    && adduser -S -G foreversafe -h /var/lib/foreversafe foreversafe
COPY --from=build /src/bin/foreversafe-server /usr/local/bin/foreversafe-server
COPY --from=build --chown=foreversafe:foreversafe /src/web /var/lib/foreversafe/web
USER foreversafe
WORKDIR /var/lib/foreversafe
EXPOSE 8081
ENTRYPOINT ["foreversafe-server"]
CMD ["-addr", "0.0.0.0:8081", "-allow-remote", "-root", "/var/lib/foreversafe/web"]
