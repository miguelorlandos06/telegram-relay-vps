// Package relay — Protocolo TRP v1 (Telegram Relay Protocol).
//
// Transporte nativo de Telegram sobre un bucket S3 anónimo:
//
//	APK (TDLib) ── pet_user_<uid>_id_<r64>.bin ──►  bucket S3  ──► server.go
//	                                                      (LIST cada 50ms, goroutines)
//	APK (poll GET exacto) ◄── resp_user_<uid>_id_<r64>[_k].bin ◄── server.go ── DC Telegram
//
// La APK nunca hace LIST: conoce el nombre exacto de la respuesta porque
// deriva del id aleatorio de 64 caracteres de su petición.
//
// Nombres de objetos (bajo el prefijo del bucket, p.ej. telegram/relay/):
//
//	pet_user_<uid>_id_<r64>.bin                    petición APK→servidor
//	resp_user_<uid>_id_<r64>.bin                   respuesta chunk 0 servidor→APK
//	resp_user_<uid>_id_<r64>_<k>.bin               respuesta chunk k≥1
//	resp_user_<uid>_c<conn>_push_<n>.bin           push chunk 0 (servidor→APK, idle)
//	resp_user_<uid>_c<conn>_push_<n>_<k>.bin       push chunk k≥1
//
// Todos los objetos viajan dentro de un sobre autenticado TDS3
// (HMAC-SHA256 + AES-256-GCM, igual que la generación anterior del relay).
package relay

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
)

// ─── Constantes de binario ───

var (
	// MagicTRP identifica cada payload TRP (pet y resp).
	MagicTRP = []byte("TRP1")
	// MagicTD* son los sobres de la capa de transporte S3.
	EnvelopeMagicLegacy = []byte("TDS2") // legacy: HMAC + plaintext
	EnvelopeMagicSecure = []byte("TDS3") // secure: HMAC + AES-GCM

	TagSize   = 32 // sha256.Size
	NonceSize = 12 // GCM estándar

	// KDFInfo fija la derivación de la clave AES (compat con generación anterior).
	KDFInfo = "todus-relay-v1/encryption-key"
)

// Flags de petición (APK→servidor).
const (
	FlagSYN byte = 0x01 // abrir conexión; payload = target
	FlagFIN byte = 0x02 // cerrar conexión (fin del stream cliente)
)

// Flags de respuesta (servidor→APK).
const (
	FlagSYNACK byte = 0x01 // conexión abierta
	FlagFINACK byte = 0x02 // conexión cerrada por el servidor
	FlagMORE   byte = 0x04 // hay un chunk k+1 en la cadena
	FlagERROR  byte = 0x08 // error (payload: código + mensaje)
)

// PetHeaderSize = magic(4) + flags(1) + seq(4) + conn(8) + rsv(1).
const PetHeaderSize = 4 + 1 + 4 + 8 + 1

// RespHeaderSize = magic(4) + flags(1) + rseq(4).
// rseq: contador global por conexión que ordena TODOS los chunks
// (cadenas de pet y push): la APK reordena por rseq y así el byte-stream
// MTProto nunca se corrompe aunque el polling se cruce.
const RespHeaderSize = 4 + 1 + 4

// Pet es una petición decodificada de la APK.
type Pet struct {
	UID   string // id del usuario en Telegram (o id de instalación pre-auth)
	R64   string // id aleatorio de 64 hex — identifica la petición
	Conn  uint64 // id de conexión virtual (aleatorio de 64 bits)
	Seq   uint32 // secuencia dentro de la conexión
	Flags byte
	Host  string // target (solo SYN)
	Port  uint16
	Data  []byte // payload del stream (solo DATA)
}

// EncodePet serializa la cabecera + payload.
func EncodePet(p *Pet) []byte {
	out := make([]byte, PetHeaderSize+len(p.Data))
	copy(out[0:4], MagicTRP)
	out[4] = p.Flags
	binary.BigEndian.PutUint32(out[5:9], p.Seq)
	binary.BigEndian.PutUint64(out[9:17], p.Conn)
	out[17] = 0 // rsv
	copy(out[PetHeaderSize:], p.Data)
	return out
}

// DecodePet parsea el payload de un pet ya desellado.
func DecodePet(raw []byte) (*Pet, error) {
	if len(raw) < PetHeaderSize {
		return nil, errors.New("pet truncado")
	}
	if string(raw[:4]) != string(MagicTRP) {
		return nil, errors.New("pet: magic incorrecto")
	}
	p := &Pet{Flags: raw[4], Seq: binary.BigEndian.Uint32(raw[5:9]), Conn: binary.BigEndian.Uint64(raw[9:17])}
	body := raw[PetHeaderSize:]
	if p.Flags&FlagSYN != 0 {
		if len(body) < 1 {
			return nil, errors.New("pet SYN sin target")
		}
		hostLen := int(body[0])
		if len(body) < 1+hostLen+2 {
			return nil, errors.New("pet SYN target truncado")
		}
		p.Host = string(body[1 : 1+hostLen])
		p.Port = binary.BigEndian.Uint16(body[1+hostLen : 1+hostLen+2])
		body = body[1+hostLen+2:]
	}
	p.Data = body
	return p, nil
}

// EncodeResp serializa una respuesta (o push): magic, flags, rseq, payload.
func EncodeResp(flags byte, rseq uint32, payload []byte) []byte {
	out := make([]byte, RespHeaderSize+len(payload))
	copy(out[0:4], MagicTRP)
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], rseq)
	copy(out[RespHeaderSize:], payload)
	return out
}

// DecodeResp parsea una respuesta (o push) ya desellada.
func DecodeResp(raw []byte) (flags byte, rseq uint32, payload []byte, err error) {
	if len(raw) < RespHeaderSize {
		return 0, 0, nil, errors.New("resp truncada")
	}
	if string(raw[:4]) != string(MagicTRP) {
		return 0, 0, nil, errors.New("resp: magic incorrecto")
	}
	return raw[4], binary.BigEndian.Uint32(raw[5:9]), raw[RespHeaderSize:], nil
}

// ─── Nombres de objetos ───

// PetKey: nombre exacto de la petición de la APK.
func PetKey(uid, r64 string) string {
	return fmt.Sprintf("pet_user_%s_id_%s.bin", uid, r64)
}

// RespKey: chunk k de la respuesta a la petición r64.
// El chunk 0 usa el nombre base (sin sufijo), k≥1 añade _k.
func RespKey(uid, r64 string, k int) string {
	if k <= 0 {
		return fmt.Sprintf("resp_user_%s_id_%s.bin", uid, r64)
	}
	return fmt.Sprintf("resp_user_%s_id_%s_%d.bin", uid, r64, k)
}

// PushKey: chunk k del push n de la conexión conn.
func PushKey(uid string, conn uint64, n uint32, k int) string {
	if k <= 0 {
		return fmt.Sprintf("resp_user_%s_c%016x_push_%010d.bin", uid, conn, n)
	}
	return fmt.Sprintf("resp_user_%s_c%016x_push_%010d_%d.bin", uid, conn, n, k)
}

// KeyPattern valida la forma exacta de un pet.
var KeyPattern = regexp.MustCompile(`^pet_user_([0-9]{1,20})_id_([0-9a-f]{64})\.bin$`)

// ParsePetKey extrae (uid, r64) del nombre de un pet.
func ParsePetKey(key string) (uid, r64 string, ok bool) {
	m := KeyPattern.FindStringSubmatch(key)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// RandomID genera un id aleatorio de 64 caracteres hex.
func RandomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%x", b)
}

// ─── Sobres autenticados (TDS2/TDS3) ───

// DeriveAESKey deriva la clave AES-256 del secreto compartido.
func DeriveAESKey(secret []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(KDFInfo))
	return h.Sum(nil)
}

// Seal envuelve data en un sobre autenticado y (opcionalmente) cifrado.
// El HMAC cubre key || 0x00 || blob: el objeto queda ligado a su nombre.
func Seal(secret, aesKey []byte, key string, data []byte) []byte {
	var blob []byte
	magic := EnvelopeMagicLegacy
	if aesKey != nil {
		enc, err := EncryptAESGCM(aesKey, data)
		if err == nil {
			blob = enc
			magic = EnvelopeMagicSecure
		} else {
			blob = data
		}
	} else {
		blob = data
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(key))
	h.Write([]byte{0})
	h.Write(blob)
	tag := h.Sum(nil)
	out := make([]byte, 4+TagSize+len(blob))
	copy(out[0:4], magic)
	copy(out[4:4+TagSize], tag)
	copy(out[4+TagSize:], blob)
	return out
}

// Open verifica y abre un sobre. Devuelve nil si es inválido.
func Open(secret, aesKey []byte, key string, envelope []byte) []byte {
	if len(envelope) < 4+TagSize {
		return nil
	}
	legacy := string(envelope[:4]) == string(EnvelopeMagicLegacy)
	secure := string(envelope[:4]) == string(EnvelopeMagicSecure)
	if !legacy && !secure {
		return nil
	}
	tag := envelope[4 : 4+TagSize]
	blob := envelope[4+TagSize:]
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(key))
	h.Write([]byte{0})
	h.Write(blob)
	if !hmac.Equal(tag, h.Sum(nil)) {
		return nil
	}
	if secure {
		if aesKey == nil {
			return nil
		}
		plain, err := DecryptAESGCM(aesKey, blob)
		if err != nil {
			return nil
		}
		return plain
	}
	return blob
}

// EncryptAESGCM: nonce(12) || ciphertext||tag.
func EncryptAESGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := randRead(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptAESGCM abre nonce||ciphertext||tag.
func DecryptAESGCM(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns+gcm.Overhead() {
		return nil, errors.New("blob demasiado corto")
	}
	return gcm.Open(nil, blob[:ns], blob[ns:], nil)
}

// ─── Allowlist de destinos (anti open-proxy) ───

// Allowlist restringe a qué destinos puede conectar el relay.
type Allowlist struct {
	cidrs   []*net.IPNet
	hosts   map[string]bool
	anyHost bool
}

// TelegramDefaults: rangos oficiales de los DC de Telegram.
func TelegramDefaults() *Allowlist {
	a := &Allowlist{hosts: map[string]bool{}}
	for _, c := range []string{
		"149.154.160.0/20",
		"91.108.0.0/16",
		"95.161.64.0/20",
		"2001:b28:f23d::/48",
		"2001:b28:f23f::/48",
		"2001:67c:4e8::/48",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			a.cidrs = append(a.cidrs, n)
		}
	}
	a.hosts["api.telegram.org"] = true
	a.anyHost = true
	return a
}

// AllowAll permite cualquier destino (solo para pruebas).
func AllowAll() *Allowlist { return &Allowlist{anyHost: true} }

// EmptyAllowlist rechaza todo.
func EmptyAllowlist() *Allowlist { return &Allowlist{hosts: map[string]bool{}} }

// Allowed comprueba host:port.
func (a *Allowlist) Allowed(host string, port uint16) bool {
	if a == nil {
		return false
	}
	if a.anyHost {
		return true
	}
	if a.hosts[host] {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// nombre: resolver no aquí; el dial lo valida por IP.
		ips, err := net.LookupIP(host)
		if err != nil {
			return false
		}
		ip = ips[0]
	}
	for _, n := range a.cidrs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func randRead(b []byte) (int, error) {
	n, err := rand.Read(b)
	return n, err
}
