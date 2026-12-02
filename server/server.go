// server.go — Relay de Telegram sobre S3 (protocolo TRP v1).
//
// Monitorea constantemente el bucket con goroutines: un LIST cada
// LIST_INTERVAL_MS (50ms por defecto, varios en vuelo a la vez), procesa
// cada pet_<uid>_id_<r64>.bin en un worker por conexión virtual y responde
// con resp_user_<uid>_id_<r64>[_k].bin. La APK nunca necesita listar:
// conoce el nombre exacto de la respuesta.
//
// Uso:
//
//	RELAY_BASE_URL=https://s3.todus.cu/public/telegram/relay \
//	PROXY_SHARED_SECRET=<hex64> ./server
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"relay-native/relay"
)

// ─── Configuración ───

type Config struct {
	BaseURL        string
	Secret         []byte
	Encryption     bool
	UserAgent      string
	HTTPTimeout    time.Duration
	ListInterval   time.Duration
	ListMaxKeys    int
	DialTimeout    time.Duration
	ReadFirstMS    int // espera de primer byte tras aplicar un pet
	ReadGapMS      int // silencio que cierra una cadena de respuesta
	RespChunk      int
	RespMax        int
	PetWindow      int           // reorder de pets
	PetWait        time.Duration // espera máx de un pet desordenado
	GCConnIdle     time.Duration
	GCAge          time.Duration
	GCInterval     time.Duration
	Heartbeat      time.Duration
	SessionMax     time.Duration
	MaxConns       int
	MaxConnsPerUID int
	AllowTelegram  bool
}

func envDur(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return time.Duration(f * float64(time.Second))
		}
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		switch v {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return def
}

func loadConfig() (*Config, error) {
	base := os.Getenv("RELAY_BASE_URL")
	if base == "" {
		base = os.Getenv("TODUS_BASE_URL")
	}
	if base == "" {
		base = "https://s3.todus.cu/public/telegram/relay"
	}
	secHex := os.Getenv("PROXY_SHARED_SECRET")
	if secHex == "" {
		secHex = os.Getenv("RELAY_SHARED_SECRET")
	}
	if secHex == "" {
		return nil, fmt.Errorf("falta PROXY_SHARED_SECRET (hex de 64+ caracteres)")
	}
	secret, err := hex.DecodeString(secHex)
	if err != nil || len(secret) < 32 {
		return nil, fmt.Errorf("PROXY_SHARED_SECRET inválido: hex de >=32 bytes")
	}
	return &Config{
		BaseURL:        base,
		Secret:         secret,
		Encryption:     envBool("ENCRYPTION_ENABLED", true),
		UserAgent:      envString("USER_AGENT", "curl/8.23.0"),
		HTTPTimeout:    envDur("HTTP_TIMEOUT", 20*time.Second),
		ListInterval:   time.Duration(envInt("LIST_INTERVAL_MS", 50)) * time.Millisecond,
		ListMaxKeys:    envInt("LIST_MAX_KEYS", 200),
		DialTimeout:    envDur("DIAL_TIMEOUT", 8*time.Second),
		ReadFirstMS:    envInt("READ_FIRST_MS", 250),
		ReadGapMS:      envInt("READ_GAP_MS", 35),
		RespChunk:      envInt("RESP_CHUNK", 64*1024),
		RespMax:        envInt("RESP_MAX", 1024*1024),
		PetWindow:      envInt("PET_WINDOW", 256),
		PetWait:        envDur("PET_WAIT", 10*time.Second),
		GCConnIdle:     envDur("GC_CONN_IDLE", 150*time.Second),
		GCAge:          envDur("GC_AGE", 15*time.Minute),
		GCInterval:     envDur("GC_INTERVAL", 60*time.Second),
		Heartbeat:      envDur("HEARTBEAT_INTERVAL", 30*time.Second),
		SessionMax:     envDur("SESSION_MAX_DURATION", 4*time.Hour),
		MaxConns:       envInt("MAX_CONNS", 512),
		MaxConnsPerUID: envInt("MAX_CONNS_PER_UID", 64),
		AllowTelegram:  envBool("ALLOWLIST_DEFAULT", true),
	}, nil
}

func envString(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// ─── Servidor ───

type Server struct {
	cfg   *Config
	store *relay.S3Store
	allow *relay.Allowlist

	mu           sync.Mutex
	conns        map[string]*Conn
	connsBy      map[string]int // conteo por uid
	seen         map[string]time.Time
	seenQ        []string
	listInflight atomic.Int64

	petsDone  atomic.Int64
	bytesUp   atomic.Int64 // DC → bucket
	bytesDown atomic.Int64 // bucket → DC
	start     time.Time
}

func main() {
	level := slog.LevelInfo
	if os.Getenv("LOG_LEVEL") == "debug" {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})))

	cfg, err := loadConfig()
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	store, err := relay.NewS3Store(cfg.BaseURL, cfg.Secret, cfg.Encryption, cfg.UserAgent, cfg.HTTPTimeout)
	if err != nil {
		slog.Error("store", "err", err)
		os.Exit(1)
	}
	var allow *relay.Allowlist
	if cfg.AllowTelegram {
		allow = relay.TelegramDefaults()
	} else {
		allow = relay.AllowAll()
		slog.Warn("ALLOWLIST deshabilitada: el relay aceptará CUALQUIER destino (solo para pruebas)")
	}
	srv := &Server{
		cfg:     cfg,
		store:   store,
		allow:   allow,
		conns:   map[string]*Conn{},
		connsBy: map[string]int{},
		seen:    map[string]time.Time{},
		start:   time.Now(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigs
		slog.Info("señal recibida, apagando…")
		cancel()
	}()

	slog.Info("relay TRP iniciado",
		"base_url", cfg.BaseURL, "list_interval", cfg.ListInterval.String(),
		"encryption", cfg.Encryption, "allowlist_telegram", cfg.AllowTelegram)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); srv.listLoop(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); srv.gcLoop(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); srv.heartbeatLoop(ctx) }()
	wg.Add(1)
	go func() { defer wg.Done(); srv.seenPruneLoop(ctx) }()
	wg.Wait()
	srv.closeAll()
	slog.Info("relay detenido")
}

// listLoop: dispara un LIST cada ListInterval aunque el anterior siga en
// vuelo (hasta 4 simultáneos): detección de pets ~interval + RTT.
func (s *Server) listLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.ListInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.listInflight.Load() >= 4 {
				continue
			}
			// freno adaptativo ante rate-limit bajo
			if rem := s.store.RateRemaining.Load(); rem >= 0 && rem < 400 {
				slog.Warn("rate-limit bajo, pausando listado", "remaining", rem)
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
			s.listInflight.Add(1)
			go func() {
				defer s.listInflight.Add(-1)
				s.listOnce(ctx)
			}()
		}
	}
}

func (s *Server) listOnce(ctx context.Context) {
	items, err := s.store.List(ctx, "pet_user_", s.cfg.ListMaxKeys)
	if err != nil {
		slog.Debug("list error", "err", err)
		return
	}
	now := time.Now()
	for _, it := range items {
		key := it.Key
		if len(s.store.KeyPrefix()) > 0 {
			if !hasPrefix(key, s.store.KeyPrefix()) {
				continue
			}
			key = key[len(s.store.KeyPrefix()):]
		}
		s.mu.Lock()
		if _, dup := s.seen[key]; dup {
			s.mu.Unlock()
			continue
		}
		s.seen[key] = now
		s.mu.Unlock()
		go s.handlePetFile(ctx, key)
	}
}

func hasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

// handlePetFile: GET + abrir + decodificar + despachar al worker + borrar.
// El pet se borra del bucket SOLO después de que el worker lo aplica.
func (s *Server) handlePetFile(ctx context.Context, relKey string) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	raw, status := s.store.Get(cctx, relKey, 2)
	if status != relay.StatusFound {
		s.unmark(relKey)
		return
	}
	pet, err := relay.DecodePet(raw)
	if err != nil {
		slog.Warn("pet inválido", "key", relKey, "err", err)
		s.store.Delete(cctx, relKey)
		s.unmark(relKey)
		return
	}
	// uid y r64 vienen del NOMBRE del objeto, no del payload
	uid, r64, ok := relay.ParsePetKey(relKey)
	if !ok {
		s.unmark(relKey)
		return
	}
	pet.UID = uid
	pet.R64 = r64
	w := s.workerFor(pet)
	if w == nil {
		s.unmark(relKey)
		return
	}
	msg := &petMsg{pet: pet, acked: make(chan struct{})}
	select {
	case w.petCh <- msg:
	case <-cctx.Done():
		slog.Warn("timeout despachando pet", "key", relKey)
		s.unmark(relKey)
		return
	}
	// esperar a que el worker lo APLIQUE antes de borrar (no perder datos)
	select {
	case <-msg.acked:
	case <-cctx.Done():
		slog.Warn("timeout esperando aplicación del pet", "key", relKey)
	}
	if s.store.Delete(cctx, relKey) {
		s.petsDone.Add(1)
	}
	s.unmark(relKey)
}

func (s *Server) unmark(key string) {
	s.mu.Lock()
	delete(s.seen, key)
	s.mu.Unlock()
}

// workerFor devuelve (o crea) el worker de la conexión virtual.
func (s *Server) workerFor(pet *relay.Pet) *Conn {
	key := fmt.Sprintf("%s/%d", pet.UID, pet.Conn)
	s.mu.Lock()
	if w, ok := s.conns[key]; ok {
		s.mu.Unlock()
		return w
	}
	if len(s.conns) >= s.cfg.MaxConns || s.connsBy[pet.UID] >= s.cfg.MaxConnsPerUID {
		s.mu.Unlock()
		slog.Warn("límite de conexiones, rechazando", "uid", pet.UID)
		go s.respondError(pet, 4, "límite de conexiones")
		return nil
	}
	w := &Conn{
		srv:        s,
		uid:        pet.UID,
		conn:       pet.Conn,
		key:        key,
		petCh:      make(chan *petMsg, 128),
		dataCh:     make(chan []byte, 128),
		quit:       make(chan struct{}),
		gapFired:   make(chan struct{}, 1),
		pending:    map[uint32]*relay.Pet{},
		pendingAck: map[uint32]*petMsg{},
		created:    time.Now(),
		lastActive: time.Now(),
	}
	s.conns[key] = w
	s.connsBy[pet.UID]++
	s.mu.Unlock()
	go w.run()
	return w
}

func (s *Server) dropConn(c *Conn) {
	s.mu.Lock()
	_, still := s.conns[c.key]
	if still {
		delete(s.conns, c.key)
		s.connsBy[c.uid]--
		if s.connsBy[c.uid] <= 0 {
			delete(s.connsBy, c.uid)
		}
	}
	s.mu.Unlock()
	if still {
		c.closeQuit()
	}
}

func (s *Server) closeAll() {
	s.mu.Lock()
	ws := make([]*Conn, 0, len(s.conns))
	for _, w := range s.conns {
		ws = append(ws, w)
	}
	s.mu.Unlock()
	for _, w := range ws {
		s.dropConn(w)
	}
}

// respondError: respuesta de error inmediata para un pet (una sola, sin MORE).
func (s *Server) respondError(pet *relay.Pet, code byte, msg string) {
	payload := append([]byte{code}, []byte(msg)...)
	blob := relay.EncodeResp(relay.FlagERROR|relay.FlagSYNACK, 0, payload)
	key := relay.RespKey(pet.UID, pet.R64, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go s.store.Put(ctx, key, blob, 2)
}

// ─── GC y heartbeat ───

func (s *Server) gcLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.GCInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.gcConns()
			s.gcObjects(ctx)
		}
	}
}

func (s *Server) gcConns() {
	now := time.Now()
	s.mu.Lock()
	var stale []*Conn
	for _, w := range s.conns {
		w.muAct.Lock()
		idle := now.Sub(w.lastActive)
		old := now.Sub(w.created)
		w.muAct.Unlock()
		if idle > s.cfg.GCConnIdle || old > s.cfg.SessionMax {
			stale = append(stale, w)
		}
	}
	s.mu.Unlock()
	for _, w := range stale {
		slog.Info("gc conn", "key", w.key, "motivo", "idle/duración")
		w.serverClose()
	}
}

func (s *Server) gcObjects(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for _, prefix := range []string{"resp_user_", "pet_user_"} {
		items, err := s.store.List(cctx, prefix, 1000)
		if err != nil {
			slog.Debug("gc list error", "prefix", prefix, "err", err)
			continue
		}
		cutoff := time.Now().Add(-s.cfg.GCAge)
		for _, it := range items {
			key := it.Key
			if p := s.store.KeyPrefix(); len(p) > 0 && hasPrefix(key, p) {
				key = key[len(p):]
			}
			if !it.LastModified.IsZero() && it.LastModified.Before(cutoff) {
				s.store.Delete(cctx, key)
			}
		}
	}
}

func (s *Server) seenPruneLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cutoff := time.Now().Add(-5 * time.Minute)
			s.mu.Lock()
			for k, ts := range s.seen {
				if ts.Before(cutoff) {
					delete(s.seen, k)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			n := len(s.conns)
			s.mu.Unlock()
			d := time.Since(s.start).Round(time.Second)
			slog.Info("heartbeat",
				"uptime", d.String(),
				"conns", n,
				"pets", s.petsDone.Load(),
				"lists", s.store.Lists.Load(),
				"gets", s.store.Gets.Load(),
				"puts", s.store.Puts.Load(),
				"deletes", s.store.Deletes.Load(),
				"rate_remaining", s.store.RateRemaining.Load(),
				"rate_hits", s.store.RateHits.Load(),
				"bytes_up", s.bytesUp.Load(),
				"bytes_down", s.bytesDown.Load(),
			)
		}
	}
}
