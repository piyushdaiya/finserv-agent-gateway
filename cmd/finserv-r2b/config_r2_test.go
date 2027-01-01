package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestR2B2PrivateConfig(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, body string
		mode       os.FileMode
		ok         bool
	}{
		{"valid", `{"Listen":"127.0.0.1:12345"}`, 0600, true},
		{"world-readable", `{}`, 0644, false},
		{"duplicate", `{"Listen":"a","Listen":"b"}`, 0600, false},
		{"unknown", `{"unrecognized":true}`, 0600, false},
		{"malformed", `{"Listen":`, 0600, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".json")
			if e := os.WriteFile(path, []byte(tc.body), tc.mode); e != nil {
				t.Fatal(e)
			}
			if e := os.Chmod(path, tc.mode); e != nil {
				t.Fatal(e)
			}
			c, e := readConfig(path)
			if (e == nil) != tc.ok {
				t.Fatal("config validation mismatch")
			}
			if tc.ok && c.Listen != "127.0.0.1:12345" {
				t.Fatal("config decode")
			}
		})
	}
	if _, e := readConfig(filepath.Join(dir, "missing")); e == nil {
		t.Fatal("missing config accepted")
	}
}
