package kernel

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func r2TestKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal("entropy")
	}
	return hex.EncodeToString(b)
}
func r2TestProfile(t *testing.T, master []byte) (*R2Profile, map[string]string) {
	t.Helper()
	if len(master) != 32 {
		t.Fatal("qualification key length")
	}
	keys := func(label string) []byte {
		b := sha256.Sum256(append(append([]byte(nil), master...), []byte(label)...))
		return b[:]
	}
	tokens := map[string]string{}
	creds := []R2Credential{}
	for _, role := range []string{Issuer, Caller, Reviewer, "ADMIN", "FOREIGN", "EXPIRED", "REVOKED"} {
		token := r2TestKey(t)
		tokens[role] = token
		actual, tenant := role, "tenant-demo"
		expiry := time.Now().Add(time.Hour)
		revoked := false
		switch role {
		case "FOREIGN":
			actual, tenant = Caller, "tenant-other"
		case "EXPIRED":
			actual, expiry = Caller, time.Now().Add(-time.Hour)
		case "REVOKED":
			actual, revoked = Caller, true
		}
		creds = append(creds, R2Credential{token, tenant, actual, expiry, revoked})
	}
	p, e := NewR2Profile(os.DirFS("../.."), keys("request"), keys("idem"), keys("verifier"), creds)
	if e != nil {
		t.Fatal("profile")
	}
	return p, tokens
}
func TestR2BTrustedIdentity(t *testing.T) {
	p, tokens := r2TestProfile(t, make([]byte, 32))
	for _, role := range []string{Issuer, Caller, Reviewer, "ADMIN"} {
		i, ok := p.registry.verify(tokens[role], time.Now())
		if !ok || i.role != role {
			t.Fatal("valid credential denied")
		}
	}
	for _, role := range []string{"EXPIRED", "REVOKED"} {
		if _, ok := p.registry.verify(tokens[role], time.Now()); ok {
			t.Fatal("inactive credential accepted")
		}
	}
	if _, ok := p.registry.verify(r2TestKey(t), time.Now()); ok {
		t.Fatal("unknown credential accepted")
	}
}
func BenchmarkR2BTokenVerify(b *testing.B) {
	token := strings.Repeat("a", 64)
	registry, e := newR2Registry(make([]byte, 32), []R2Credential{{Token: token, Tenant: "tenant-demo", Role: Caller, Expires: time.Now().Add(time.Hour)}})
	if e != nil {
		b.Fatal("registry")
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if _, ok := registry.verify(token, now); !ok {
			b.Fatal("verify")
		}
	}
}
