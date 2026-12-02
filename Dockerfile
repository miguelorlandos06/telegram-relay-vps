# ─── telegram-relay-vps: relay TRP sobre S3 ───
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY relay/ relay/
COPY server/ server/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./server

FROM alpine:3.20
RUN adduser -D -H relay
COPY --from=build /out/server /usr/local/bin/relay-server
USER relay
# RELAY_BASE_URL, PROXY_SHARED_SECRET y demás tuning por entorno (ver .env.example)
ENTRYPOINT ["relay-server"]
