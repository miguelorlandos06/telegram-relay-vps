package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"relay-native/relay"
)

// Conn: una conexión virtual APK↔DC.
//
// Goroutines:
//   - reader: bloquea en el TCP del DC y reenvía lo leído a dataCh
//   - writer: máquina de estados — aplica pets por orden de seq y convierte
//     los datos leídos del DC en cadenas resp_/push_ con contador global
//     rseq, para que la APK reordene sin romper el byte-stream MTProto.
//
// Invariantes de orden (los que hacen el protocolo a prueba de carreras):
//  1. Los pets se aplican estrictamente por seq (reorder con ventana).
//  2. Los datos del DC leídos mientras una cadena de pet está abierta van a
//     esa cadena; sin cadena abierta, a una cadena push.
//  3. Un pet nuevo cierra ANTES cualquier cadena abierta (pet o push): las
//     cadenas nunca se cruzan.
//  4. Cada chunk subido lleva rseq incremental por conexión.
//  5. Al desmontar la conexión se sube un chunk push vacío con FINACK.
type Conn struct {
	srv  *Server
	uid  string
	conn uint64
	key  string

	petCh  chan *petMsg
	dataCh chan []byte // nil = EOF del DC
	quit   chan struct{}

	created    time.Time
	muAct      sync.Mutex
	lastActive time.Time
	quitOnce   sync.Once

	// Estado exclusivo del writer:
	tcp        net.Conn
	nextSeq    uint32
	pending    map[uint32]*relay.Pet
	pendingAck map[uint32]*petMsg
	chain      *chainCtx
	pushChain  *chainCtx
	pushN      uint32
	rseq       uint32
	closed     bool
	gapTimer   *time.Timer
	gapFired   chan struct{}
}

// chainCtx: cadena de respuesta abierta (de pet o push).
type chainCtx struct {
	isPush    bool
	r64       string // cadena de pet
	n         uint32 // cadena push
	k         int    // próximo índice a subir
	buf       []byte
	lastData  time.Time
	deadline  time.Time // espera del primer byte (solo cadena de pet)
	flags     byte      // SYNACK/FINACK base
	eof       bool      // FIN: cerrar conexión al terminar la cadena
	flushMore bool      // el último chunk subido llevó MORE
}

type petMsg struct {
	pet   *relay.Pet
	acked chan struct{}
}

func (c *Conn) run() {
	c.writerLoop()
	c.srv.dropConn(c)
}

// readerLoop: absorbe el TCP del DC sin bloquear al writer.
func (c *Conn) readerLoop(tcp net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := tcp.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			select {
			case c.dataCh <- data:
			case <-c.quit:
				return
			}
		}
		if err != nil {
			select {
			case c.dataCh <- nil:
			case <-c.quit:
			case <-time.After(500 * time.Millisecond):
			}
			return
		}
	}
}

func (c *Conn) touch() {
	c.muAct.Lock()
	c.lastActive = time.Now()
	c.muAct.Unlock()
}

// ─── writer: bucle principal ───

func (c *Conn) writerLoop() {
	for {
		if c.closed {
			return
		}
		// Prioridad absoluta a los pets: ningún dato se les adelanta.
		select {
		case msg := <-c.petCh:
			c.handlePet(msg)
			continue
		default:
		}
		// Temporizador de la cadena abierta.
		var timerCh <-chan time.Time
		if c.chain != nil || c.pushChain != nil {
			wait, kind := c.chainWait()
			if wait <= 0 {
				c.chainFire(kind)
				continue
			}
			t := time.NewTimer(wait)
			timerCh = t.C
			defer t.Stop()
		}
		select {
		case msg := <-c.petCh:
			c.handlePet(msg)
		case d, ok := <-c.dataCh:
			if !ok {
				return
			}
			c.handleData(d)
		case <-timerCh:
			_, kind := c.chainWait()
			c.chainFire(kind)
		case <-c.gapFired:
			if len(c.pending) > 0 {
				c.failConn("pet perdido en la ventana de reorder")
				return
			}
		case <-c.quit:
			return
		}
	}
}

// chainWait: cuánto esperar y por qué motivo ("first" | "gap").
func (c *Conn) chainWait() (time.Duration, string) {
	ch := c.chain
	if ch == nil {
		ch = c.pushChain
	}
	if ch == nil {
		return 0, ""
	}
	if !ch.deadline.IsZero() {
		d := time.Until(ch.deadline)
		if d <= 0 {
			return 0, "first"
		}
		return d, "first"
	}
	gap := c.srv.cfg.ReadGapMS - int(time.Since(ch.lastData).Milliseconds())
	if gap <= 0 {
		return 0, "gap"
	}
	return time.Duration(gap) * time.Millisecond, "gap"
}

// chainFire: venció la espera del primer byte o el gap de silencio.
func (c *Conn) chainFire(kind string) {
	if c.chain != nil {
		c.closeChain()
		return
	}
	if c.pushChain != nil {
		c.closePushChain()
	}
}

func (c *Conn) handlePet(msg *petMsg) {
	p := msg.pet
	c.touch()
	if p.Seq < c.nextSeq {
		// duplicado ya aplicado
		close(msg.acked)
		return
	}
	if p.Seq > c.nextSeq {
		if int(p.Seq-c.nextSeq) > c.srv.cfg.PetWindow {
			c.failConn(fmt.Sprintf("seq salta %d→%d", c.nextSeq, p.Seq))
			close(msg.acked)
			return
		}
		c.pending[p.Seq] = p
		c.pendingAck[p.Seq] = msg
		if c.gapTimer == nil {
			c.gapTimer = time.AfterFunc(c.srv.cfg.PetWait, func() {
				select {
				case c.gapFired <- struct{}{}:
				case <-c.quit:
				}
			})
		}
		return
	}
	c.applyPet(p)
	close(msg.acked)
	// drenar en orden los pendientes
	for {
		np, ok := c.pending[c.nextSeq]
		if !ok {
			break
		}
		nm := c.pendingAck[c.nextSeq]
		delete(c.pending, c.nextSeq)
		delete(c.pendingAck, c.nextSeq)
		c.applyPet(np)
		if nm != nil {
			close(nm.acked)
		}
	}
	if len(c.pending) == 0 && c.gapTimer != nil {
		c.gapTimer.Stop()
		c.gapTimer = nil
	}
}

func (c *Conn) handleData(d []byte) {
	c.touch()
	if d == nil {
		// EOF del DC: cerrar cadenas y avisar con FINACK push
		c.closeActiveChains()
		c.emitFinackPush()
		c.finish("EOF del DC")
		return
	}
	if c.chain != nil {
		c.appendData(c.chain, d)
		return
	}
	if c.closed || c.tcp == nil {
		return
	}
	if c.pushChain == nil {
		c.pushChain = &chainCtx{isPush: true, n: c.pushN, k: 0, lastData: time.Now()}
	}
	c.appendData(c.pushChain, d)
}

// ─── aplicación de pets ───

func (c *Conn) applyPet(p *relay.Pet) {
	// regla 3: un pet nuevo cierra cualquier cadena abierta
	c.closeActiveChains()

	switch {
	case p.Flags&relay.FlagSYN != 0:
		c.applySYN(p)
	case p.Flags&relay.FlagFIN != 0:
		c.applyFIN(p)
	default:
		c.applyDATA(p)
	}
	c.nextSeq++
}

func (c *Conn) applySYN(p *relay.Pet) {
	if c.tcp != nil {
		slog.Warn("SYN duplicado", "conn", c.key)
		c.srv.respondError(p, 1, "SYN duplicado")
		c.failConn("SYN duplicado")
		return
	}
	if p.Host == "" || p.Port == 0 {
		c.srv.respondError(p, 2, "target inválido")
		c.failConn("target inválido")
		return
	}
	if !c.srv.allow.Allowed(p.Host, p.Port) {
		slog.Warn("target rechazado por allowlist", "conn", c.key, "host", p.Host, "port", p.Port)
		c.srv.respondError(p, 5, "destino no permitido")
		c.failConn("destino no permitido: " + p.Host)
		return
	}
	dialer := &net.Dialer{Timeout: c.srv.cfg.DialTimeout}
	tcp, err := dialer.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
	if err != nil {
		slog.Warn("dial DC falló", "host", p.Host, "port", p.Port, "err", err)
		c.srv.respondError(p, 6, "no se pudo conectar al destino")
		c.failConn("dial: " + err.Error())
		return
	}
	if tc, ok := tcp.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	c.tcp = tcp
	go c.readerLoop(tcp)
	slog.Info("conn abierta", "conn", c.key, "target", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
	// el SYN puede llevar los primeros bytes del handshake MTProto
	if len(p.Data) > 0 {
		c.srv.bytesDown.Add(int64(len(p.Data)))
		if !c.writeDC(p.Data) {
			return
		}
	}
	c.chain = &chainCtx{
		r64:      p.R64,
		k:        0,
		flags:    relay.FlagSYNACK,
		lastData: time.Now(),
		deadline: time.Now().Add(time.Duration(c.srv.cfg.ReadFirstMS) * time.Millisecond),
	}
}

func (c *Conn) applyDATA(p *relay.Pet) {
	c.srv.bytesDown.Add(int64(len(p.Data)))
	if c.tcp == nil {
		c.srv.respondError(p, 3, "DATA sin SYN")
		c.failConn("DATA sin SYN")
		return
	}
	if len(p.Data) > 0 && !c.writeDC(p.Data) {
		return
	}
	c.chain = &chainCtx{
		r64:      p.R64,
		k:        0,
		lastData: time.Now(),
		deadline: time.Now().Add(time.Duration(c.srv.cfg.ReadFirstMS) * time.Millisecond),
	}
}

func (c *Conn) applyFIN(p *relay.Pet) {
	if c.tcp == nil {
		// FIN sin conexión: confirmar cerrado
		blob := relay.EncodeResp(relay.FlagFINACK, c.rseq, nil)
		c.rseq++
		c.put(relay.RespKey(c.uid, p.R64, 0), blob)
		c.finish("FIN sin conexión")
		return
	}
	if tc, ok := c.tcp.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	// recoger lo que quede (drenaje corto) y cerrar
	c.chain = &chainCtx{
		r64:      p.R64,
		k:        0,
		flags:    relay.FlagFINACK,
		eof:      true,
		lastData: time.Now(),
		deadline: time.Now().Add(400 * time.Millisecond),
	}
}

func (c *Conn) writeDC(data []byte) bool {
	c.tcp.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.tcp.Write(data); err != nil {
		slog.Warn("write DC falló", "conn", c.key, "err", err)
		c.failConn("write DC: " + err.Error())
		return false
	}
	c.tcp.SetWriteDeadline(time.Time{})
	return true
}

// ─── cadenas ───

func (c *Conn) appendData(ch *chainCtx, d []byte) {
	ch.lastData = time.Now()
	if !ch.deadline.IsZero() {
		ch.deadline = time.Time{}
	}
	ch.buf = append(ch.buf, d...)
	if len(ch.buf) >= c.srv.cfg.RespChunk {
		c.flushChunk(ch, ch.buf, true)
		ch.buf = make([]byte, 0, c.srv.cfg.RespChunk)
	}
}

// flushChunk sube un chunk con rseq global. more=MORE (viene k+1).
func (c *Conn) flushChunk(ch *chainCtx, data []byte, more bool) {
	flags := ch.flags
	if more {
		flags |= relay.FlagMORE
	}
	blob := relay.EncodeResp(flags, c.rseq, data)
	c.rseq++
	var key string
	if ch.isPush {
		key = relay.PushKey(c.uid, c.conn, ch.n, ch.k)
	} else {
		key = relay.RespKey(c.uid, ch.r64, ch.k)
	}
	if !c.put(key, blob) {
		slog.Error("PUT resp falló", "key", key)
		c.failConn("PUT resp falló")
		return
	}
	c.srv.bytesUp.Add(int64(len(data)))
	ch.k++
	ch.flushMore = more
}

// closeChain cierra la cadena de pet activa con un chunk final sin MORE.
func (c *Conn) closeChain() {
	ch := c.chain
	if ch == nil {
		return
	}
	if len(ch.buf) > 0 || ch.flushMore || !ch.deadline.IsZero() {
		// buf pendiente → último chunk con datos
		// flushMore → chunk vacío que cierra la cadena
		// deadline pendiente → pet sin respuesta del DC: chunk vacío
		c.flushChunk(ch, ch.buf, false)
	}
	c.chain = nil
	if ch.eof {
		c.finish("FIN del cliente")
	}
}

func (c *Conn) closePushChain() {
	ch := c.pushChain
	if ch == nil {
		return
	}
	if len(ch.buf) > 0 || ch.flushMore {
		c.flushChunk(ch, ch.buf, false)
	}
	c.pushChain = nil
	c.pushN++
}

func (c *Conn) closeActiveChains() {
	if c.chain != nil {
		c.closeChain()
	}
	if c.pushChain != nil {
		c.closePushChain()
	}
}

// emitFinackPush: aviso final de cierre por el canal push.
func (c *Conn) emitFinackPush() {
	blob := relay.EncodeResp(relay.FlagFINACK, c.rseq, nil)
	c.rseq++
	c.put(relay.PushKey(c.uid, c.conn, c.pushN, 0), blob)
	c.pushN++
}

func (c *Conn) put(key string, blob []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return c.srv.store.Put(ctx, key, blob, 3)
}

func (c *Conn) finish(reason string) {
	if c.closed {
		return
	}
	c.closed = true
	c.closeActiveChains()
	if c.tcp != nil {
		c.tcp.Close()
		c.tcp = nil
	}
	if c.gapTimer != nil {
		c.gapTimer.Stop()
		c.gapTimer = nil
	}
	slog.Info("conn cerrada", "conn", c.key, "motivo", reason)
}

func (c *Conn) failConn(reason string) {
	c.emitFinackPush()
	c.finish("error: " + reason)
}

func (c *Conn) closeQuit() {
	c.quitOnce.Do(func() { close(c.quit) })
}

func (c *Conn) serverClose() {
	c.emitFinackPush()
	c.finish("cierre del servidor (gc)")
	c.closeQuit()
}
