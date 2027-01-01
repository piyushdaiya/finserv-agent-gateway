package r2btransport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

var correlationRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var bundleRE = regexp.MustCompile(`^bundle_[0-9a-f]{32}$`)

type handler struct {
	store   *kernel.R2Store
	exports string
	limit   chan struct{}
}

// NewHandler is the local TLS ingress and owner of the private evidence sink.
func NewHandler(s *kernel.R2Store, exportDir string) (http.Handler, error) {
	if s == nil {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	p, e := filepath.Abs(exportDir)
	if e != nil {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	info, e := os.Lstat(p)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	return &handler{s, p, make(chan struct{}, 16)}, nil
}
func write(w http.ResponseWriter, status int, m kernel.Object) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	if m["schema_version"] == "problem/v1" {
		m["title"] = http.StatusText(status)
	}
	w.WriteHeader(status)
	// A socket failure never causes redispatch.
	_ = json.NewEncoder(w).Encode(m)
}
func problem(w http.ResponseWriter, status int, code, correlation string) {
	write(w, status, kernel.Object{"schema_version": "problem/v1", "status": status, "code": code, "correlation_id": correlation})
}
func (h *handler) writeBundle(b *kernel.R2Bundle) error {
	if b == nil || !bundleRE.MatchString(b.ID) {
		return kernel.Code("AUDIT_PERSISTENCE_FAILED")
	}
	dir := filepath.Join(h.exports, b.ID)
	if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	if e := os.WriteFile(filepath.Join(dir, "events.json"), b.Events, 0600); e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(dir, "manifest.json"), b.Manifest, 0600)
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		problem(w, 503, "SERVICE_UNAVAILABLE", "unavailable")
		return
	}
	corr := "trace_" + hex.EncodeToString(nonce[:])
	bad := func(status int, code string) { problem(w, status, code, corr) }
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || r.TLS == nil {
		bad(403, "ROLE_NOT_AUTHORIZED")
		return
	}
	select {
	case h.limit <- struct{}{}:
		defer func() { <-h.limit }()
	default:
		bad(429, "RATE_LIMIT_EXCEEDED")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	for _, v := range r.Header {
		if len(v) != 1 {
			bad(400, "INVALID_REQUEST")
			return
		}
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || strings.Contains(r.RequestURI, "%") || len(r.URL.Path) > 256 {
		bad(400, "INVALID_REQUEST")
		return
	}
	if c := r.Header.Get("X-Correlation-ID"); c != "" {
		if !correlationRE.MatchString(c) {
			bad(400, "INVALID_CORRELATION_ID")
			return
		}
		corr = c
	}
	if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
		w.Header().Set("X-Correlation-ID", corr)
	}
	r.Body = http.MaxBytesReader(w, r.Body, kernel.MaxJSON+1)
	reply := h.store.Handle(ctx, kernel.R2Call{
		Method: r.Method, Path: r.URL.Path, Authorization: r.Header.Get("Authorization"),
		CorrelationID: corr, IdempotencyKey: r.Header.Get("Idempotency-Key"), ContentType: r.Header.Get("Content-Type"),
		ContentLength: r.ContentLength, HasBody: r.ContentLength != 0 || len(r.TransferEncoding) > 0, Body: r.Body,
	})
	if reply.Bundle != nil {
		if e = h.writeBundle(reply.Bundle); e != nil {
			bad(503, "SERVICE_UNAVAILABLE")
			return
		}
	}
	write(w, reply.Status, reply.Body)
}
