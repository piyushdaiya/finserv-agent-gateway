package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

func TestR2B3StartupRejections(t *testing.T) {
	for _, args := range [][]string{nil, {"--bogus"}, {"--config", "unused", "--mode", "wrong"}, {"--config", "unused", "extra"}, {"--config", filepath.Join(t.TempDir(), "missing")}} {
		if e := run(args); e == nil {
			t.Fatal("invalid startup arguments accepted")
		}
	}
	base := config{RequestKey: strings.Repeat("11", 32), IdemKey: strings.Repeat("22", 32), VerifierKey: strings.Repeat("33", 32), Repository: "../..",
		Credentials: []kernel.R2Credential{{Token: strings.Repeat("ab", 32), Tenant: "tenant-demo", Role: kernel.Caller, Expires: time.Now().Add(time.Hour)}},
		DatabaseDSN: "postgresql://finserv_r2b_runtime:not-a-live-password@127.0.0.1:15433/finserv_r2b_test_0000000000000002?sslmode=disable",
		FixtureCA:   filepath.Join(t.TempDir(), "missing-ca"), FixtureURL: "https://127.0.0.1:15444/conformance", FixtureCredential: strings.Repeat("cd", 32),
	}
	for _, tc := range []struct {
		name   string
		mutate func(*config)
		mode   string
	}{
		{"request-key", func(c *config) { c.RequestKey = "bad" }, "serve"},
		{"idem-key", func(c *config) { c.IdemKey = "bad" }, "serve"},
		{"verifier-key", func(c *config) { c.VerifierKey = "bad" }, "serve"},
		{"key-separation", func(c *config) { c.IdemKey = c.RequestKey }, "serve"},
		{"bad-dsn", func(c *config) { c.DatabaseDSN = "://bad" }, "serve"},
		{"wrong-role", func(c *config) { c.DatabaseDSN = strings.Replace(c.DatabaseDSN, "runtime", "migrator", 1) }, "serve"},
		{"migrate-runtime", func(c *config) {}, "migrate"},
		{"remote-db", func(c *config) { c.DatabaseDSN = strings.Replace(c.DatabaseDSN, "127.0.0.1", "192.0.2.1", 1) }, "serve"},
		{"wrong-port", func(c *config) { c.DatabaseDSN = strings.Replace(c.DatabaseDSN, "15433", "5432", 1) }, "serve"},
		{"wrong-database", func(c *config) {
			c.DatabaseDSN = strings.Replace(c.DatabaseDSN, "finserv_r2b_test_0000000000000002", "other", 1)
		}, "serve"},
		{"extra-query", func(c *config) { c.DatabaseDSN += "&extra=1" }, "serve"},
		{"fragment", func(c *config) { c.DatabaseDSN += "#bad" }, "serve"},
		{"missing-ca", func(c *config) {}, "serve"},
		{"invalid-ca", func(c *config) {
			c.FixtureCA = filepath.Join(t.TempDir(), "ca")
			if e := os.WriteFile(c.FixtureCA, []byte("invalid synthetic CA"), 0600); e != nil {
				t.Fatal(e)
			}
		}, "serve"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mutate(&c)
			raw, e := json.Marshal(c)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(t.TempDir(), "startup.json")
			if e = os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = run([]string{"--config", path, "--mode", tc.mode}); e == nil {
				t.Fatal("invalid startup accepted")
			}
		})
	}
}
