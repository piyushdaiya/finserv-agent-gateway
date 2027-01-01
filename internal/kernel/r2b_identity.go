package kernel

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"time"
)

// R2Credential is synthetic-only startup material. No request or credential
// value is persisted. Entries are immutable until an explicit service restart.
type R2Credential struct {
	Token   string
	Tenant  string
	Role    string
	Expires time.Time
	Revoked bool
}
type r2Identity struct {
	tenant, actor, principal, role string
	expires                        time.Time
}
type r2IdentityEntry struct {
	digest   []byte
	identity r2Identity
	revoked  bool
}
type r2Registry struct {
	key     []byte
	entries []r2IdentityEntry
}

func r2TokenDigest(key []byte, token string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("finserv-r2b-token/v1\x00" + token))
	return h.Sum(nil)
}
func r2Role(tenant, role string, expires time.Time) (r2Identity, bool) {
	if tenant != "tenant-demo" && tenant != "tenant-other" {
		return r2Identity{}, false
	}
	i := r2Identity{tenant: tenant, role: role, expires: expires}
	switch role {
	case Issuer:
		i.actor, i.principal = "issuer-demo", "issuer-principal-demo"
	case Caller:
		i.actor, i.principal = "agent-demo", "human-demo"
	case Reviewer:
		i.actor, i.principal = "reviewer-demo", "human-reviewer-demo"
	case "ADMIN":
		i.actor, i.principal = "admin-demo", "human-admin-demo"
	default:
		return r2Identity{}, false
	}
	return i, true
}
func newR2Registry(key []byte, credentials []R2Credential) (*r2Registry, error) {
	if len(key) != 32 || len(credentials) == 0 || len(credentials) > 16 {
		return nil, invalid
	}
	r := &r2Registry{key: append([]byte(nil), key...)}
	seen := map[string]bool{}
	for _, c := range credentials {
		t, e := hex.DecodeString(c.Token)
		i, ok := r2Role(c.Tenant, c.Role, c.Expires)
		if e != nil || len(t) != 32 || hex.EncodeToString(t) != c.Token || !ok || c.Expires.IsZero() || c.Expires.After(time.Now().Add(24*time.Hour)) {
			return nil, invalid
		}
		d := r2TokenDigest(key, c.Token)
		k := hex.EncodeToString(d)
		if seen[k] {
			return nil, invalid
		}
		seen[k] = true
		r.entries = append(r.entries, r2IdentityEntry{d, i, c.Revoked})
	}
	return r, nil
}
func (r *r2Registry) verify(token string, now time.Time) (r2Identity, bool) {
	if len(token) != 64 {
		return r2Identity{}, false
	}
	d := r2TokenDigest(r.key, token)
	var i r2Identity
	ok := false
	for _, e := range r.entries {
		if hmac.Equal(d, e.digest) && !e.revoked && now.Before(e.identity.expires) {
			i, ok = e.identity, true
		}
	}
	return i, ok
}

// R2Profile uses the existing deterministic kernel and exact synthetic
// fixture catalog. It intentionally supports only the two fixed demo tenants
// and the one reviewed conformance workflow, not arbitrary external packs.
type R2Profile struct {
	template  *Kernel
	scope     Object
	binding   string
	key, idem []byte
	registry  *r2Registry
}

func NewR2Profile(fsys fs.FS, requestKey, idemKey, verifierKey []byte, credentials []R2Credential) (*R2Profile, error) {
	if len(requestKey) != 32 || len(idemKey) != 32 || bytes.Equal(requestKey, idemKey) || bytes.Equal(requestKey, verifierKey) || bytes.Equal(idemKey, verifierKey) {
		return nil, invalid
	}
	registry, e := newR2Registry(verifierKey, credentials)
	if e != nil {
		return nil, e
	}
	c, e := LoadContracts(fsys)
	if e != nil {
		return nil, e
	}
	pins := map[string][32]byte{
		"conformance-policy":                    {0x46, 0xea, 0x29, 0x1b, 0x49, 0x36, 0xe6, 0xdf, 0x58, 0x4f, 0x85, 0x35, 0xb2, 0x69, 0x2e, 0xaa, 0x4d, 0x67, 0x68, 0x32, 0xf2, 0x46, 0xcc, 0x4b, 0x96, 0xd5, 0x90, 0x3b, 0xbf, 0x5a, 0xbf, 0x7a},
		"conformance-action-catalog":            {0x5a, 0x5e, 0x56, 0x9d, 0xf0, 0x9b, 0x34, 0x64, 0x8a, 0x89, 0xaf, 0x81, 0xe1, 0x15, 0x4f, 0x09, 0x86, 0x6f, 0x0f, 0xd1, 0xbd, 0xca, 0x62, 0xc9, 0x18, 0x82, 0x30, 0xc1, 0x29, 0xe7, 0xa8, 0x0c},
		"conformance-data-access-profile-read":  {0x58, 0x20, 0x3c, 0x0e, 0x61, 0xbc, 0x18, 0x69, 0x20, 0x4b, 0x96, 0xf8, 0xf4, 0x3f, 0x7a, 0x6c, 0xfd, 0x8a, 0xd1, 0x7c, 0xa7, 0x33, 0x3e, 0xba, 0x67, 0xe8, 0xdb, 0xd6, 0xf6, 0x90, 0x2c, 0x9a},
		"conformance-data-access-profile-write": {0x87, 0x65, 0x18, 0xc1, 0x22, 0x78, 0x54, 0x79, 0xf4, 0xeb, 0x85, 0x1d, 0x5d, 0x0b, 0x6f, 0x00, 0x58, 0x48, 0xcc, 0xf2, 0xf9, 0x7b, 0xc0, 0x69, 0x7d, 0x4d, 0x90, 0x45, 0xf5, 0x87, 0x2e, 0x06},
		"canonical-workflow-start":              {0x18, 0xd8, 0x76, 0x6a, 0x6b, 0x8f, 0x83, 0xc0, 0xd5, 0x1a, 0x7b, 0xcb, 0x2a, 0x83, 0x62, 0xda, 0x80, 0x5d, 0x34, 0x03, 0x45, 0xb5, 0xdc, 0xd7, 0x82, 0xc7, 0x24, 0x4b, 0xd6, 0xa4, 0x42, 0xd7},
	}
	read := func(name string) ([]byte, error) {
		b, e := fs.ReadFile(fsys, "test/fixtures/"+name+".json")
		if e != nil {
			return nil, e
		}
		h := sha256.Sum256(b)
		if want, ok := pins[name]; !ok || h != want {
			return nil, invalid
		}
		return b, nil
	}
	p, e := read("conformance-policy")
	if e != nil {
		return nil, e
	}
	a, e := read("conformance-action-catalog")
	if e != nil {
		return nil, e
	}
	rd, e := read("conformance-data-access-profile-read")
	if e != nil {
		return nil, e
	}
	wr, e := read("conformance-data-access-profile-write")
	if e != nil {
		return nil, e
	}
	w, e := read("canonical-workflow-start")
	if e != nil {
		return nil, e
	}
	k, e := New(c, bytes.NewReader(p), bytes.NewReader(a), []io.Reader{bytes.NewReader(rd), bytes.NewReader(wr)}, requestKey)
	if e != nil {
		return nil, e
	}
	scope, e := c.Decode("workflow-start/v1", bytes.NewReader(w))
	if e != nil {
		return nil, e
	}
	if len(k.actions) != 2 || k.actions["conformance.read"].definition == nil || k.actions["conformance.write"].definition == nil {
		return nil, invalid
	}
	binding, e := Commitment(requestKey, "r2b-profile/v1", Object{"policy": k.policy.digest, "read": k.actions["conformance.read"].digest, "write": k.actions["conformance.write"].digest, "scope": scope, "idem": hex.EncodeToString(idemKey)})
	if e != nil {
		return nil, e
	}
	return &R2Profile{k, scope, binding, append([]byte(nil), requestKey...), append([]byte(nil), idemKey...), registry}, nil
}
func (p *R2Profile) scopeFor(tenant string, expiry time.Time) Object {
	// Shallow copy is safe: nested deterministic fixture maps remain immutable.
	m := Object{}
	for k, v := range p.scope {
		m[k] = v
	}
	m["tenant_id"] = tenant
	m["expires_at"] = expiry.UTC().Format(time.RFC3339Nano)
	return m
}
