package r2btransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

var tokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// R2AdapterConfig is operator-owned, never request-owned. Only a pinned loopback
// HTTPS endpoint is allowed. The credential is never forwarded from the caller.
type AdapterConfig struct {
	URL        string
	CAPEM      []byte
	Credential string
}
type Adapter struct {
	client          *http.Client
	url, credential string
}

func NewAdapter(c AdapterConfig) (*Adapter, error) {
	u, e := url.Parse(c.URL)
	if e != nil || u.Scheme != "https" || u.Hostname() != "127.0.0.1" || u.Path != "/conformance" || u.RawPath != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery || len(c.Credential) != 64 || !tokenRE.MatchString(c.Credential) {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1024 || port > 65535 {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.CAPEM) {
		return nil, kernel.Code("INVALID_REQUEST")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "127.0.0.1"}, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != u.Host || network != "tcp" {
				return nil, kernel.Code("INVALID_REQUEST")
			}
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", addr)
		}}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Adapter{cl, u.String(), c.Credential}, nil
}

// send is private; production callers must present a single-use committed intent.
// A response error is UNKNOWN, never a proof of non-execution.
func (a *Adapter) send(ctx context.Context, token, kind string, increment int64) bool {
	b, e := kernel.Canonical(kernel.Object{"token": token, "action": kind, "increment": increment})
	if e != nil {
		return false
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, a.url, bytes.NewReader(b))
	if e != nil {
		return false
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.credential)
	resp, e := a.client.Do(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		return false
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 262145))
	if e != nil || len(raw) > 262144 {
		return false
	}
	v, e := kernel.Decode(bytes.NewReader(raw))
	m, ok := v.(kernel.Object)
	return e == nil && ok && len(m) == 1 && m["status"] == "COMPLETED"
}

// Dispatch consumes the opaque single-use capability from the kernel broker.
func (a *Adapter) Dispatch(ctx context.Context, intent *kernel.R2DispatchIntent) bool {
	token, kind, increment, ok := intent.Take()
	if !ok || a == nil || a.client == nil {
		return false
	}
	return a.send(ctx, token, kind, increment)
}
