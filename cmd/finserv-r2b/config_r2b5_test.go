package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

func TestR2B5PrivateConfigBoundary(t *testing.T) {
	dir := t.TempDir()
	put := func(path string, body []byte) {
		t.Helper()
		if e := os.WriteFile(path, body, 0600); e != nil {
			t.Fatal(e)
		}
	}
	rejected := func(path string) {
		t.Helper()
		if _, e := readConfig(path); e == nil {
			t.Fatal("unsafe config path accepted")
		}
	}
	valid := filepath.Join(dir, "private.json")
	put(valid, []byte(`{"Listen":"127.0.0.1:12345"}`))
	got, e := readConfig(valid)
	if e != nil || got.Listen != "127.0.0.1:12345" {
		t.Fatal("private config rejected", e)
	}
	rejected("private.json")
	rejected(dir + string(os.PathSeparator) + "." + string(os.PathSeparator) + "private.json")
	rejected(dir)
	other := t.TempDir()
	outside := filepath.Join(other, "outside.json")
	put(outside, []byte("{}"))
	for _, target := range []string{valid, outside} {
		link := filepath.Join(dir, "symlink")
		if e := os.Symlink(target, link); e != nil {
			t.Fatal(e)
		}
		rejected(link)
		if e := os.Remove(link); e != nil {
			t.Fatal(e)
		}
	}
	alias := filepath.Join(dir, "alias")
	if e := os.Symlink(other, alias); e != nil {
		t.Fatal(e)
	}
	rejected(filepath.Join(alias, "outside.json"))
	target := filepath.Join(dir, "hard-target")
	put(target, []byte("{}"))
	link := filepath.Join(dir, "hard-link")
	if e := os.Link(target, link); e != nil {
		t.Fatal(e)
	}
	rejected(link)
	rejected(target)
	fifo := filepath.Join(dir, "fifo")
	if e := syscall.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	rejected(fifo)
	big := filepath.Join(dir, "large.json")
	put(big, bytes.Repeat([]byte(" "), kernel.MaxJSON+1))
	rejected(big)
	insecure := filepath.Join(dir, "writable")
	if e := os.Mkdir(insecure, 0700); e != nil {
		t.Fatal(e)
	}
	child := filepath.Join(insecure, "private.json")
	put(child, []byte("{}"))
	if e := os.Chmod(insecure, 0770); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := os.Chmod(insecure, 0700); e != nil {
			t.Error(e)
		}
	})
	rejected(child)
}
