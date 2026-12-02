# ─── telegram-relay-vps: relay TRP sobre S3 ───
# bin/server  → servidor (monitoriza el bucket, conecta con los DC)
# bin/client  → cliente de referencia (mtproto | bench | http | ratetest | bridge)
# bin/xtest   → test de compatibilidad Go↔Java del protocolo

GO ?= go
LDFLAGS := -trimpath -ldflags="-s -w"

.PHONY: all server client xtest clean fmt vet

all: server client xtest

server:
	$(GO) build $(LDFLAGS) -o bin/server ./server

client:
	$(GO) build $(LDFLAGS) -o bin/client ./client

xtest:
	$(GO) build $(LDFLAGS) -o bin/xtest ./xtest

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
