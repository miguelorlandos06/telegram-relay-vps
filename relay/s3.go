package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ─── Cliente S3 mínimo (estilo MinIO anónimo, solo stdlib) ───

// StoreStatus clasifica el resultado de cada operación.
type StoreStatus int

const (
	StatusFound StoreStatus = iota
	StatusAbsent
	StatusForbidden
	StatusRateLimited
	StatusNetworkError
)

func (s StoreStatus) String() string {
	switch s {
	case StatusFound:
		return "found"
	case StatusAbsent:
		return "absent"
	case StatusForbidden:
		return "forbidden"
	case StatusRateLimited:
		return "rate_limited"
	case StatusNetworkError:
		return "network_error"
	}
	return "unknown"
}

// S3Store: cliente HTTP(S) del bucket con sobre TDS2/TDS3.
type S3Store struct {
	baseURL    string // p.ej. https://s3.todus.cu/public/telegram/relay
	bucketRoot string // p.ej. https://s3.todus.cu/public
	keyPrefix  string // p.ej. telegram/relay/
	secret     []byte
	aesKey     []byte
	userAgent  string
	client     *http.Client

	// Métricas atómicas.
	Gets, Puts, Deletes, Lists atomic.Int64
	Errs, RateHits             atomic.Int64
	// RateRemaining visto más recientemente (-1 = desconocido).
	RateRemaining atomic.Int64
}

// NewS3Store construye el cliente. HTTP/2 con multiplexado para polling agresivo.
func NewS3Store(baseURL string, secret []byte, encryption bool, userAgent string, timeout time.Duration) (*S3Store, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("base_url inválida: %s", baseURL)
	}
	// bucket root = esquema://host/<primer segmento>; prefijo = resto.
	path := strings.Trim(u.Path, "/")
	seg := strings.SplitN(path, "/", 2)
	bucketRoot := u.Scheme + "://" + u.Host + "/" + seg[0]
	var keyPrefix string
	if len(seg) == 2 && seg[1] != "" {
		keyPrefix = seg[1] + "/"
	}
	var aesKey []byte
	if encryption {
		aesKey = DeriveAESKey(secret)
	}
	tr := &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 128,
		MaxConnsPerHost:     0, // HTTP/2 multiplexa; sin límite duro
		IdleConnTimeout:     120 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: false},
	}
	st := &S3Store{
		baseURL:    baseURL,
		bucketRoot: bucketRoot,
		keyPrefix:  keyPrefix,
		secret:     secret,
		aesKey:     aesKey,
		userAgent:  userAgent,
		client:     &http.Client{Transport: tr, Timeout: timeout},
	}
	st.RateRemaining.Store(-1) // desconocido hasta ver la primera cabecera
	return st, nil
}

func (s *S3Store) objectURL(key string) string {
	return s.baseURL + "/" + url.PathEscape(key)
}

// KeyPrefix devuelve el prefijo de las llaves dentro del bucket
// (p.ej. "telegram/relay/"); "" si el bucket es la raíz.
func (s *S3Store) KeyPrefix() string { return s.keyPrefix }

// SealEnvuelve data para el objeto key.
func (s *S3Store) SealEnv(key string, data []byte) []byte {
	return Seal(s.secret, s.aesKey, key, data)
}

// OpenEnv abre el sobre del objeto key; nil si inválido.
func (s *S3Store) OpenEnv(key string, envelope []byte) []byte {
	return Open(s.secret, s.aesKey, key, envelope)
}

func (s *S3Store) newReq(ctx context.Context, method, urlStr string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, urlStr, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.userAgent)
	return req, nil
}

func (s *S3Store) trackRate(resp *http.Response) {
	if v := resp.Header.Get("X-Amz-Ratelimit-Remaining"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			s.RateRemaining.Store(n)
		}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		s.RateHits.Add(1)
	}
}

// Put sube un objeto sellado, con reintentos ante rate-limit/5xx.
func (s *S3Store) Put(ctx context.Context, key string, data []byte, retries int) bool {
	target := s.objectURL(key)
	sealed := s.SealEnv(key, data)
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		s.Puts.Add(1)
		req, err := s.newReq(ctx, http.MethodPut, target, bytes.NewReader(sealed))
		if err != nil {
			lastErr = err
			continue
		}
		req.ContentLength = int64(len(sealed))
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			s.Errs.Add(1)
			s.sleepBackoff(attempt, ctx)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		s.trackRate(resp)
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return true
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("put status %d", resp.StatusCode)
			s.sleepBackoff(attempt, ctx)
			continue
		}
		slog.Warn("put rechazado", "key", key, "status", resp.StatusCode)
		return false
	}
	slog.Warn("put agotó reintentos", "key", key, "err", lastErr)
	return false
}

// Get obtiene y abre un objeto. (nil, StatusAbsent) cuando no existe:
// es la señal de polling para la APK.
func (s *S3Store) Get(ctx context.Context, key string, retries int) ([]byte, StoreStatus) {
	target := s.objectURL(key)
	for attempt := 0; attempt <= retries; attempt++ {
		s.Gets.Add(1)
		req, err := s.newReq(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		resp, err := s.client.Do(req)
		if err != nil {
			s.Errs.Add(1)
			s.sleepBackoff(attempt, ctx)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		s.trackRate(resp)
		switch {
		case resp.StatusCode == http.StatusOK:
			return s.OpenEnv(key, body), StatusFound
		case resp.StatusCode == http.StatusNotFound:
			return nil, StatusAbsent
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
			slog.Warn("get auth error", "key", key, "status", resp.StatusCode)
			return nil, StatusForbidden
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			s.sleepBackoff(attempt, ctx)
			continue
		default:
			slog.Warn("get status inesperado", "key", key, "status", resp.StatusCode)
			return nil, StatusNetworkError
		}
	}
	return nil, StatusRateLimited
}

// GetRaw como Get pero sin abrir el sobre (para depuración).
func (s *S3Store) GetRaw(ctx context.Context, key string) ([]byte, int) {
	req, err := s.newReq(ctx, http.MethodGet, s.objectURL(key), nil)
	if err != nil {
		return nil, 0
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return body, resp.StatusCode
}

// Delete borra un objeto (idempotente; 404 = ok).
func (s *S3Store) Delete(ctx context.Context, key string) bool {
	s.Deletes.Add(1)
	req, err := s.newReq(ctx, http.MethodDelete, s.objectURL(key), nil)
	if err != nil {
		return false
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.Errs.Add(1)
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == 200 || resp.StatusCode == 202 || resp.StatusCode == 204 || resp.StatusCode == 404
}

// ListItem: entrada del listado.
type ListItem struct {
	Key          string
	Size         int64
	LastModified time.Time
}

type listBucketXML struct {
	IsTruncated bool `xml:"IsTruncated"`
	Contents    []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
}

// List enumera objetos bajo un prefijo relativo (p.ej. "pet_user_").
// El listado es la ÚNICA operación de descubrimiento y solo la usa el servidor.
func (s *S3Store) List(ctx context.Context, prefix string, maxKeys int) ([]ListItem, error) {
	s.Lists.Add(1)
	q := url.Values{}
	q.Set("prefix", s.keyPrefix+prefix)
	q.Set("max-keys", strconv.Itoa(maxKeys))
	target := s.bucketRoot + "/?" + q.Encode()
	req, err := s.newReq(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.Errs.Add(1)
		return nil, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.trackRate(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list status %d", resp.StatusCode)
	}
	var parsed listBucketXML
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("list xml: %w", err)
	}
	items := make([]ListItem, 0, len(parsed.Contents))
	for _, c := range parsed.Contents {
		lm, _ := time.Parse(time.RFC3339, c.LastModified)
		items = append(items, ListItem{Key: c.Key, Size: c.Size, LastModified: lm})
	}
	return items, nil
}

func (s *S3Store) sleepBackoff(attempt int, ctx context.Context) {
	d := time.Duration(150*(attempt+1)) * time.Millisecond
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
