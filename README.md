# telegram-relay-vps

Relay de Telegram sobre un bucket S3 anónimo (protocolo **TRP v1** — Telegram Relay Protocol). Este servidor corre en el lado con internet sano, monitoriza constantemente el bucket y tiende un puente entre la APK (que solo puede hablar HTTP contra el S3) y los datacenters de Telegram.

Diseñado para redes rotas (Cuba): si el único protocolo que llega es HTTPS a un bucket S3, Telegram completo viaja igual.

## Cómo funciona

```
APK (TDLib parcheado) ── pet_user_<uid>_id_<r64>.bin ──►  bucket S3  ──►  server (LIST cada 50 ms)
APK (polling GET exacto) ◄── resp_user_<uid>_id_<r64>[_k].bin ◄──────── server ──► DC de Telegram (TCP)
```

- **La APK nunca hace LIST**: conoce el nombre exacto de la respuesta porque deriva del id aleatorio de 64 caracteres de su propia petición.
- **Servidor LIST constante**: un LIST cada `LIST_INTERVAL_MS` (50 ms por defecto), hasta 4 en vuelo; cada petición se procesa en su propia goroutine.
- **Cadenas de respuesta**: cuando el DC responde más de lo que cabe en un chunk, el servidor publica `resp_..._<r64>_1.bin`, `_2`, … con el flag `MORE`; la APK sigue la cadena.
- **Push en reposo**: sin peticiones en vuelo, el servidor publica actualizaciones en `resp_user_<uid>_c<conn>_push_<n>[_k].bin` (contador incremental que la APK sondea).
- **Orden garantizado por rseq**: cada chunk lleva un contador global `rseq` por conexión; la APK reordena por `rseq` y el byte-stream de MTProto nunca se corrompe aunque el polling se cruce.
- **Sobre TDS3 autenticado y cifrado**: cada objeto en el bucket viaja como `TDS3 | HMAC-SHA256(secreto, clave‖0‖blob) | AES-256-GCM(payload)`. El bucket solo ve tráfico S3 opaco e indistinguible de `curl`.
- **Allowlist de Telegram**: por defecto solo se aceptan destinos en los rangos oficiales de los DC de Telegram (anti open-proxy).

## Nombres de objetos

| Objeto | Dirección | Contenido |
| --- | --- | --- |
| `pet_user_<uid>_id_<r64>.bin` | APK → servidor | trama TRP (SYN/FIN/DATA) |
| `resp_user_<uid>_id_<r64>.bin` | servidor → APK | respuesta chunk 0 |
| `resp_user_<uid>_id_<r64>_<k>.bin` | servidor → APK | respuesta chunk k≥1 |
| `resp_user_<uid>_c<conn>_push_<n>.bin` | servidor → APK | push chunk 0 |
| `resp_user_<uid>_c<conn>_push_<n>_<k>.bin` | servidor → APK | push chunk k≥1 |

`<uid>` es el id de Telegram del usuario (o un id de instalación estable pre-autorización), `<r64>` un id aleatorio de 64 hex, `<conn>` un id de conexión virtual de 64 bits.

## Protocolo TRP v1

Cabecera de petición (18 B, big-endian):

```
"TRP1" | flags u8 | seq u32 | conn u64 | rsv u8 | [target (SYN)] | payload
```

- `SYN (0x01)`: abrir conexión; payload inicial = `len_host u8 | host | port u16` + primeros bytes del stream.
- `DATA`: payload del stream TCP hacia el DC.
- `FIN (0x02)`: cierre de escritura del cliente.

Cabecera de respuesta (9 B):

```
"TRP1" | flags u8 | rseq u32 | payload
```

- `SYNACK (0x01)`: conexión establecida.
- `MORE (0x04)`: hay un chunk k+1 en la cadena.
- `FINACK (0x02)`: conexión cerrada por el servidor.
- `ERROR (0x08)`: payload = `código u8 | mensaje`.

## Configuración

Variables de entorno (ver `.env.example`):

| Variable | Defecto | Descripción |
| --- | --- | --- |
| `RELAY_BASE_URL` | `https://s3.todus.cu/public/telegram/relay` | URL del bucket |
| `PROXY_SHARED_SECRET` | — | **obligatorio**, hex de 32+ bytes; igual que la APK |
| `ENCRYPTION_ENABLED` | `true` | sobres TDS3 (AES-GCM); `false` = TDS2 legacy |
| `LIST_INTERVAL_MS` | `50` | cadencia del LIST (hasta 4 en vuelo) |
| `LIST_MAX_KEYS` | `200` | objetos por LIST |
| `READ_FIRST_MS` | `250` | espera del primer byte del DC tras un pet |
| `READ_GAP_MS` | `35` | silencio que cierra una cadena de respuesta |
| `RESP_CHUNK` | `65536` | tamaño máx de chunk de respuesta |
| `PET_WINDOW` / `PET_WAIT` | `256` / `10s` | reorder de pets desordenados |
| `MAX_CONNS` / `MAX_CONNS_PER_UID` | `512` / `64` | límites de conexiones virtuales |
| `ALLOWLIST_DEFAULT` | `true` | restringir destinos a los DC de Telegram |
| `SESSION_MAX_DURATION` | `4h` | vida máx de una conexión virtual |
| `LOG_LEVEL` | `info` | `debug` para trazas del bucket |

## Uso

```bash
RELAY_BASE_URL=https://s3.todus.cu/public/telegram/relay \
PROXY_SHARED_SECRET=<hex64> ./bin/server
```

Cliente de referencia (prueba E2E de handshake MTProto por el túnel):

```bash
./bin/client -mode mtproto -dc 149.154.167.51:443
# iter 0: resPQ OK (85 bytes) — RTT 320ms
```

Otros modos del cliente: `bench` (latencia N iteraciones), `http` (descarga por el túnel), `ratetest` (sonda de rate-limit del bucket), `bridge` (puente TCP local).

## Compilar

```bash
make all        # bin/server + bin/client + bin/xtest
make server
make client
```

## Despliegue

- **GitHub Actions** (recomendado): el workflow `relay-server` compila el servidor, ejecuta el selftest E2E (handshake MTProto real contra un DC de Telegram por el túnel) y mantiene el relay corriendo con relanzamiento automático. Configura los secrets `PROXY_SHARED_SECRET`, `RELAY_BASE_URL`, `TG_BOT_TOKEN`, `TG_GROUP_ID` y `GH_TOKEN`.
- **Docker**: `docker build -t telegram-relay-vps . && docker run --rm -e PROXY_SHARED_SECRET=… telegram-relay-vps`.
- **Binario directo**: `make server && ./bin/server`.

## Cliente de la APK

La APK es [`telegram-x-relay`](https://github.com/miguelorlandos06/telegram-x-relay): Telegram X con TDLib parcheado que usa este transporte de forma nativa (sin SOCKS5, sin listener TCP). Toda la lógica cliente del protocolo TRP vive en `client/client.go` de este repo — es la plantilla exacta de `RelayConnection.java` de la APK.
