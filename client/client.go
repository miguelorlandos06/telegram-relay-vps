// client.go — Cliente de referencia del protocolo TRP v1.
//
// Simula EXACTAMENTE lo que hará la APK: sube peticiones
// pet_user_<uid>_id_<r64>.bin y hace polling GET del nombre exacto de la
// respuesta (NUNCA lista el bucket). Incluye:
//
//	client -mode mtproto   handshake MTProto req_pq real contra un DC
//	client -mode http      prueba de throughput (GET HTTP por el túnel)
//	client -mode bench     barrido de latencia del handshake MTProto
//	client -mode ratetest  sonda de rate-limit del bucket
//
// La implementación de RelayConn es la plantilla 1:1 del transporte Java
// que irá en la APK (reorder por rseq, polling adaptativo, canal push).
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"relay-native/relay"
)

// ─── Configuración ───

type ClientConfig struct {
	BaseURL     string
	Secret      []byte
	Encryption  bool
	UserAgent   string
	UID         string
	PollMs      int // polling de respuesta (primera fase)
	PollMaxMs   int // techo del backoff
	PushPollMs  int // polling del canal push en reposo
	ChunkSize   int
	ConnTimeout time.Duration
}

func main() {
	var (
		mode    = flag.String("mode", "mtproto", "mtproto | http | bench | ratetest")
		baseURL = flag.String("base-url", envOr("RELAY_BASE_URL", "https://s3.todus.cu/public/telegram/relay"), "URL del bucket")
		secHex  = flag.String("secret", os.Getenv("PROXY_SHARED_SECRET"), "secreto compartido (hex)")
		noEnc   = flag.Bool("no-encryption", false, "desactivar AES-GCM")
		uid     = flag.String("uid", strconv.FormatInt(1000000000+int64(os.Getpid())%1000000000, 10), "id de usuario")
		target  = flag.String("dc", "149.154.167.51:443", "host:port del DC de Telegram (u otro destino si el relay lo permite)")
		httpURL = flag.String("http-url", "http://127.0.0.1:8099/big.bin", "URL del modo http")
		n       = flag.Int("n", 5, "iteraciones del bench")
		par     = flag.Int("par", 1, "paralelismo del bench")
		pollMs  = flag.Int("poll-ms", 50, "intervalo inicial de polling de resp")
		pollMax = flag.Int("poll-max-ms", 160, "techo del backoff de polling")
		pushMs  = flag.Int("push-poll-ms", 100, "polling del push en reposo")
		chunk   = flag.Int("chunk", 16*1024, "tamaño máx de chunk subido")
	)
	flag.Parse()
	if *secHex == "" {
		fmt.Fprintln(os.Stderr, "falta -secret / PROXY_SHARED_SECRET")
		os.Exit(1)
	}
	secret, err := hex.DecodeString(*secHex)
	if err != nil || len(secret) < 32 {
		fmt.Fprintln(os.Stderr, "secreto inválido (hex >=32 bytes)")
		os.Exit(1)
	}
	level := slog.LevelInfo
	if os.Getenv("LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	cfg := &ClientConfig{
		BaseURL:     strings.TrimRight(*baseURL, "/"),
		Secret:      secret,
		Encryption:  !*noEnc,
		UserAgent:   "curl/8.23.0",
		UID:         *uid,
		PollMs:      *pollMs,
		PollMaxMs:   *pollMax,
		PushPollMs:  *pushMs,
		ChunkSize:   *chunk,
		ConnTimeout: 40 * time.Second,
	}
	store, err := relay.NewS3Store(cfg.BaseURL, cfg.Secret, cfg.Encryption, cfg.UserAgent, 30*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	switch *mode {
	case "mtproto":
		runMTProto(store, cfg, *target, 1)
	case "bench":
		runBench(store, cfg, *target, *n, *par)
	case "http":
		runHTTP(store, cfg, *httpURL)
	case "ratetest":
		runRateTest(store)
	case "bridge":
		runBridge(store, cfg)
	default:
		fmt.Fprintln(os.Stderr, "modo desconocido:", *mode)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ─── RelayConn: la plantilla del transporte de la APK ───

// RelayConn: conexión virtual sobre el bucket. Se escribe como un stream
// (Write) y se lee como un stream (Read), igual que hará el puente con el
// socket de TDLib en la APK.
type RelayConn struct {
	store  *relay.S3Store
	cfg    *ClientConfig
	uid    string
	conn   uint64
	seq    uint32
	target string

	// buffers del stream de lectura (orden por rseq)
	rseqExpected uint32
	rbuf         map[uint32][]byte
	rcond        *sync.Cond
	rrmu         sync.Mutex
	eof          bool
	err          string

	// estado del down-loop
	pets      []string // r64 pendientes por consumir (orden de envío)
	pushN     uint32
	pollTimer *time.Ticker
	closed    bool
	closeOnce sync.Once
	upWaiting chan struct{} // señala al up-loop que hay datos que leer
	writeBuf  []byte
	writeMu   sync.Mutex
	writeCond *sync.Cond
	stats     Stats
}

// Stats del lado cliente (para el bench).
type Stats struct {
	PutMs      []float64
	FirstHitMs []float64
	TotalMs    []float64
	RxBytes    int64
	TxBytes    int64
	Polls      int
}

// NewRelayConn crea la conexión virtual (todavía no envía el SYN).
func NewRelayConn(store *relay.S3Store, cfg *ClientConfig, target string) *RelayConn {
	var b [8]byte
	rand.Read(b[:])
	c := &RelayConn{
		store:     store,
		cfg:       cfg,
		uid:       cfg.UID,
		conn:      binary.BigEndian.Uint64(b[:]),
		target:    target,
		rbuf:      map[uint32][]byte{},
		upWaiting: make(chan struct{}, 1),
	}
	c.rcond = sync.NewCond(&c.rrmu)
	c.writeCond = sync.NewCond(&c.writeMu)
	return c
}

// Open: envía el SYN (con payload inicial si existe) y arranca el down-loop.
func (c *RelayConn) Open(initial []byte) error {
	host, portStr, err := splitHostPort(c.target)
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(portStr)
	tgt := make([]byte, 0, 1+len(host)+2)
	tgt = append(tgt, byte(len(host)))
	tgt = append(tgt, host...)
	tgt = binary.BigEndian.AppendUint16(tgt, uint16(port))
	tgt = append(tgt, initial...)
	r64 := relay.RandomID()
	blob := relay.EncodePet(&relay.Pet{
		UID: c.uid, R64: r64, Conn: c.conn, Seq: c.seq, Flags: relay.FlagSYN, Data: tgt,
	})
	c.seq++
	t0 := time.Now()
	if !c.put(relay.PetKey(c.uid, r64), blob) {
		return fmt.Errorf("SYN: fallo el PUT")
	}
	c.writeMu.Lock()
	c.stats.PutMs = append(c.stats.PutMs, float64(time.Since(t0).Microseconds())/1000.0)
	c.writeMu.Unlock()
	c.pets = append(c.pets, r64)
	go c.downLoop()
	return nil
}

// Write: bufferiza bytes del stream local; el up-loop los convierte en pets.
// Implementación de referencia: acumular y señalar.
func (c *RelayConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	c.writeBuf = append(c.writeBuf, p...)
	c.writeMu.Unlock()
	select {
	case c.upWaiting <- struct{}{}:
	default:
	}
	return len(p), nil
}

// Read: bloquea hasta que haya bytes ordenados por rseq (o EOF/error).
func (c *RelayConn) Read(p []byte) (int, error) {
	c.rrmu.Lock()
	defer c.rrmu.Unlock()
	for {
		if data, ok := c.rbuf[c.rseqExpected]; ok {
			delete(c.rbuf, c.rseqExpected)
			c.rseqExpected++
			n := copy(p, data)
			if n < len(data) {
				// conservar el resto para la próxima lectura
				c.rbuf[c.rseqExpected-1] = data[n:]
				c.rseqExpected--
			}
			c.stats.RxBytes += int64(n)
			return n, nil
		}
		if c.eof {
			return 0, io.EOF
		}
		if c.err != "" {
			return 0, fmt.Errorf("%s", c.err)
		}
		c.rcond.Wait()
	}
}

// Close: FIN al servidor y limpieza de estado.
func (c *RelayConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed = true
		// FIN
		r64 := relay.RandomID()
		blob := relay.EncodePet(&relay.Pet{UID: c.uid, R64: r64, Conn: c.conn, Seq: c.seq, Flags: relay.FlagFIN})
		c.put(relay.PetKey(c.uid, r64), blob)
		c.rrmu.Lock()
		c.eof = true
		c.rcond.Broadcast()
		c.rrmu.Unlock()
		select {
		case c.upWaiting <- struct{}{}:
		default:
		}
	})
	return nil
}

// upLoop: drena writeBuf en pets. En la APK este bucle lee del socket de
// TDLib; aquí lo maneja sendLoop directo (véase flushWrites).
func (c *RelayConn) flushWrites(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.upWaiting:
		}
		for {
			c.writeMu.Lock()
			if len(c.writeBuf) == 0 {
				c.writeMu.Unlock()
				break
			}
			n := len(c.writeBuf)
			if n > c.cfg.ChunkSize {
				n = c.cfg.ChunkSize
			}
			data := make([]byte, n)
			copy(data, c.writeBuf[:n])
			c.writeBuf = c.writeBuf[n:]
			c.writeMu.Unlock()
			c.sendDataPet(data)
		}
		if c.closed {
			return
		}
	}
}

func (c *RelayConn) sendDataPet(data []byte) {
	r64 := relay.RandomID()
	blob := relay.EncodePet(&relay.Pet{
		UID: c.uid, R64: r64, Conn: c.conn, Seq: c.seq, Data: data,
	})
	c.seq++
	c.stats.TxBytes += int64(len(data))
	t0 := time.Now()
	if !c.put(relay.PetKey(c.uid, r64), blob) {
		c.setError("pet PUT falló")
		return
	}
	d := float64(time.Since(t0).Microseconds()) / 1000.0
	c.writeMu.Lock()
	c.stats.PutMs = append(c.stats.PutMs, d)
	c.writeMu.Unlock()
	c.pushPet(r64, data)
}

// pushPet registra un pet enviado para que el down-loop consuma su cadena.
func (c *RelayConn) pushPet(r64 string, data []byte) {
	c.rrmu.Lock()
	c.pets = append(c.pets, r64)
	c.rrmu.Unlock()
	select {
	case c.upWaiting <- struct{}{}:
	default:
	}
}

// downLoop: consume cadenas de pets (en orden de envío) y pushes.
func (c *RelayConn) downLoop() {
	pollInterval := c.cfg.PollMs
	for !c.isClosed() {
		// 1) cadenas de pets pendientes (en orden)
		c.rrmu.Lock()
		var cur string
		if len(c.pets) > 0 {
			cur = c.pets[0]
		}
		c.rrmu.Unlock()
		if cur != "" {
			k := 0
			chainStart := time.Now()
			for {
				key := relay.RespKey(c.uid, cur, k)
				raw, status := c.get(key)
				if status != relay.StatusFound {
					c.stats.Polls++
					if time.Since(chainStart) > c.cfg.ConnTimeout {
						c.setError("timeout esperando resp del pet")
						return
					}
					sleepJitter(pollInterval)
					pollInterval = nextBackoff(pollInterval, c.cfg.PollMaxMs)
					continue
				}
				flags, rseq, payload, err := relay.DecodeResp(raw)
				if err != nil {
					c.setError("resp inválida: " + err.Error())
					return
				}
				if flags&relay.FlagERROR != 0 {
					c.setError(fmt.Sprintf("servidor: error %s", string(payload)))
					return
				}
				c.applyChunk(flags, rseq, payload)
				if flags&relay.FlagMORE == 0 {
					break
				}
				k++
				pollInterval = c.cfg.PollMs // siguiente chunk: rápido
			}
			c.rrmu.Lock()
			c.pets = c.pets[1:]
			c.rrmu.Unlock()
			pollInterval = c.cfg.PollMs
			continue
		}
		// 2) reposo: polling del canal push
		key := relay.PushKey(c.uid, c.conn, c.pushN, 0)
		raw, status := c.get(key)
		c.stats.Polls++
		if status == relay.StatusFound {
			k := 0
			for {
				flags, rseq, payload, err := relay.DecodeResp(raw)
				if err != nil {
					c.setError("push inválido")
					return
				}
				if flags&relay.FlagERROR != 0 {
					c.setError("servidor: error en push")
					return
				}
				c.applyChunk(flags, rseq, payload)
				if flags&relay.FlagMORE == 0 {
					break
				}
				k++
				raw, status = c.get(relay.PushKey(c.uid, c.conn, c.pushN, k))
				for status != relay.StatusFound {
					sleepJitter(25)
					raw, status = c.get(relay.PushKey(c.uid, c.conn, c.pushN, k))
				}
			}
			c.rrmu.Lock()
			c.pushN++
			c.rrmu.Unlock()
			continue
		}
		sleepJitter(c.cfg.PushPollMs)
	}
}

// applyChunk reordena por rseq y entrega al stream local.
func (c *RelayConn) applyChunk(flags byte, rseq uint32, payload []byte) {
	c.rrmu.Lock()
	if rseq >= c.rseqExpected {
		c.rbuf[rseq] = payload
	}
	if flags&relay.FlagFINACK != 0 {
		c.eof = true
	}
	c.rcond.Broadcast()
	c.rrmu.Unlock()
	if flags&relay.FlagFINACK != 0 {
		c.closeOnce.Do(func() { c.closed = true })
	}
}

func (c *RelayConn) isClosed() bool {
	c.rrmu.Lock()
	defer c.rrmu.Unlock()
	return c.closed
}

func (c *RelayConn) setError(msg string) {
	c.rrmu.Lock()
	c.err = msg
	c.rcond.Broadcast()
	c.rrmu.Unlock()
}

func (c *RelayConn) put(key string, blob []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return c.store.Put(ctx, key, blob, 3)
}

func (c *RelayConn) get(key string) ([]byte, relay.StoreStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return c.store.Get(ctx, key, 0)
}

func sleepJitter(ms int) {
	d := time.Duration(ms) * time.Millisecond
	time.Sleep(d)
}

func nextBackoff(cur, max int) int {
	next := cur + cur/3
	if next > max {
		next = max
	}
	return next
}

func splitHostPort(s string) (string, string, error) {
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return "", "", fmt.Errorf("target inválido: %s", s)
	}
	return s[:i], s[i+1:], nil
}

// ─── Modo bridge: el transporte nativo de TDLib ───

// runBridge sirve el socket unix abstracto "relay_transport". TDLib
// parcheado conecta aquí, envía [len u8][host][port u16 BE] y recibe un
// byte ACK; a partir de ahí el flujo MTProto puro viaja por el relay TRP.
// Este código es la plantilla 1:1 de RelayTransportServer.java en la APK.
func runBridge(store *relay.S3Store, cfg *ClientConfig) {
	sockPath := os.Getenv("RELAY_BRIDGE_SOCKET")
	if sockPath == "" {
		sockPath = "@relay_transport" // espacio de nombres abstracto de Linux
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		fmt.Println("bridge: no se pudo abrir el socket:", err)
		os.Exit(1)
	}
	defer ln.Close()
	fmt.Printf("bridge: escuchando en %s (transporte nativo de TDLib)\n", sockPath)
	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Println("bridge: accept:", err)
			continue
		}
		go handleBridgeConn(store, cfg, c)
	}
}

func handleBridgeConn(store *relay.S3Store, cfg *ClientConfig, c net.Conn) {
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	// handshake nativo: [hostLen u8][host][port u16 BE]
	var head [3]byte
	if _, err := io.ReadFull(c, head[:1]); err != nil {
		return
	}
	hostLen := int(head[0])
	if hostLen <= 0 || hostLen > 255 {
		c.Write([]byte{0x00})
		return
	}
	hostBuf := make([]byte, hostLen)
	if _, err := io.ReadFull(c, hostBuf); err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	port := uint16(portBuf[0])<<8 | uint16(portBuf[1])
	target := fmt.Sprintf("%s:%d", string(hostBuf), port)
	// ACK: conexión virtual creada
	c.SetReadDeadline(time.Time{})
	if _, err := c.Write([]byte{0x01}); err != nil {
		return
	}
	fmt.Printf("bridge: TDLib → %s\n", target)

	conn := NewRelayConn(store, cfg, target)
	if err := conn.Open(nil); err != nil {
		fmt.Println("bridge: SYN falló:", err)
		return
	}
	go conn.flushWrites(context.Background())

	done := make(chan struct{}, 2)
	// TDLib → relay (lectura del socket unix → pets)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 16*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				conn.Close()
				return
			}
		}
	}()
	// relay → TDLib (cadenas resp → socket unix)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					conn.Close()
					return
				}
			}
			if err != nil {
				c.Close()
				return
			}
		}
	}()
	<-done
	<-done
	fmt.Printf("bridge: conexión %s cerrada (tx=%d rx=%d polls=%d)\n", target, conn.stats.TxBytes, conn.stats.RxBytes, conn.stats.Polls)
}

// ─── MTProto: handshake req_pq_multi sin cifrar (como lo hace TDLib) ───

// buildReqPq arma el paquete MTProto sin cifrar en el formato moderno de
// TDLib (NoCryptoHeader de 8 bytes): [auth_key_id=0 (8B)][req_pq_multi
// constructor LE (4B)][nonce (16B)] = 28 bytes. Sin msg_id ni length.
func buildReqPq() []byte {
	out := make([]byte, 8+20)
	binary.LittleEndian.PutUint32(out[8:12], 0xBE7E8EF1) // req_pq_multi#be7e8ef1
	nonce := make([]byte, 16)
	rand.Read(nonce)
	copy(out[12:], nonce)
	return out
}

// parseResPQ valida que la respuesta sea un resPQ (formato moderno:
// [auth_key_id=0 (8B)][resPQ#05162463 + nonce + server_nonce + pq + fps]).
func parseResPQ(buf []byte) error {
	if len(buf) < 8+4 {
		return fmt.Errorf("respuesta demasiado corta (%d)", len(buf))
	}
	if binary.LittleEndian.Uint64(buf[0:8]) != 0 {
		return fmt.Errorf("auth_key_id != 0")
	}
	if binary.LittleEndian.Uint32(buf[8:12]) != 0x05162463 { // resPQ
		return fmt.Errorf("no es resPQ (constructor %#x)", binary.LittleEndian.Uint32(buf[8:12]))
	}
	return nil
}

func runMTProto(store *relay.S3Store, cfg *ClientConfig, target string, iters int) []*time.Duration {
	var times []*time.Duration
	for i := 0; i < iters; i++ {
		conn := NewRelayConn(store, cfg, target)
		t0 := time.Now()
		err := conn.Open(buildReqPq())
		if err != nil {
			fmt.Printf("iter %d: fallo el SYN: %v\n", i, err)
			continue
		}
		go conn.flushWrites(context.Background())
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		dt := time.Since(t0)
		if err != nil {
			fmt.Printf("iter %d: lectura: %v\n", i, err)
			continue
		}
		if err := parseResPQ(buf[:n]); err != nil {
			fmt.Printf("iter %d: MTProto inválido: %v\n", i, err)
			conn.Close()
			continue
		}
		fmt.Printf("iter %d: resPQ OK (%d bytes) — RTT %v\n", i, n, dt.Round(time.Millisecond))
		times = append(times, &dt)
		conn.Close()
	}
	return times
}

func runBench(store *relay.S3Store, cfg *ClientConfig, target string, n, par int) {
	results := make(chan float64, n)
	var wg sync.WaitGroup
	for w := 0; w < par; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < n/par; i++ {
				conn := NewRelayConn(store, cfg, target)
				t0 := time.Now()
				if err := conn.Open(buildReqPq()); err != nil {
					fmt.Println("err:", err)
					continue
				}
				go conn.flushWrites(context.Background())
				buf := make([]byte, 4096)
				_, err := conn.Read(buf)
				dt := time.Since(t0)
				if err == nil && parseResPQ(buf) == nil {
					results <- float64(dt.Microseconds()) / 1000.0
				}
				conn.Close()
			}
		}()
	}
	wg.Wait()
	close(results)
	var ms []float64
	for v := range results {
		ms = append(ms, v)
	}
	if len(ms) == 0 {
		fmt.Println("sin resultados")
		return
	}
	sort.Float64s(ms)
	fmt.Printf("handshake MTProto por TRP: n=%d\n", len(ms))
	fmt.Printf("  min=%.0fms  p50=%.0fms  p90=%.0fms  max=%.0fms\n",
		ms[0], pct(ms, 50), pct(ms, 90), ms[len(ms)-1])
}

func pct(sorted []float64, p int) float64 {
	i := len(sorted) * p / 100
	if i >= len(sorted) {
		i = len(sorted) - 1
	}
	return sorted[i]
}

func runHTTP(store *relay.S3Store, cfg *ClientConfig, rawurl string) {
	u := rawURL(rawurl)
	conn := NewRelayConn(store, cfg, u.host)
	ctx := context.Background()
	t0 := time.Now()
	if err := conn.Open([]byte("GET " + u.path + " HTTP/1.0\r\nHost: " + u.host + "\r\n\r\n")); err != nil {
		fmt.Println("SYN fallo:", err)
		return
	}
	go conn.flushWrites(ctx)
	total := 0
	buf := make([]byte, 32*1024)
	for {
		n, err := conn.Read(buf)
		total += n
		if err != nil || total > 64*1024*1024 {
			break
		}
	}
	dt := time.Since(t0)
	fmt.Printf("descargados %d bytes por el túnel en %v (%.1f KB/s)\n", total, dt.Round(time.Millisecond), float64(total)/1024.0/dt.Seconds())
	conn.Close()
}

type rawURLT struct{ host, path string }

func rawURL(u string) rawURLT {
	s := u
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	i := strings.Index(s, "/")
	if i < 0 {
		return rawURLT{host: s, path: "/"}
	}
	return rawURLT{host: s[:i], path: s[i:]}
}

// runRateTest: sonda del rate-limit del bucket.
func runRateTest(store *relay.S3Store) {
	tr := &http.Transport{MaxIdleConnsPerHost: 64, ForceAttemptHTTP2: true}
	cl := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	base := strings.TrimRight(os.Getenv("RELAY_BASE_URL"), "/")
	if base == "" {
		base = "https://s3.todus.cu/public/telegram/relay"
	}
	key := relay.PetKey("9999999", relay.RandomID())
	store.Put(context.Background(), key, []byte("sonda"), 1)
	fmt.Println("sonda de rate-limit: 300 GET en ráfaga…")
	var limited, okc int
	remaining := ""
	for i := 0; i < 300; i++ {
		req, _ := http.NewRequest(http.MethodGet, base+"/"+key, nil)
		req.Header.Set("User-Agent", "curl/8.23.0")
		resp, err := cl.Do(req)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 || resp.StatusCode == 404 {
			okc++
		}
		if resp.StatusCode == 429 {
			limited++
		}
		if v := resp.Header.Get("X-Amz-Ratelimit-Remaining"); v != "" {
			remaining = v
		}
	}
	fmt.Printf("ok=%d limitados(429)=%d remaining=%s\n", okc, limited, remaining)
	store.Delete(context.Background(), key)
}
