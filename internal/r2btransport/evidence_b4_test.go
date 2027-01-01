package r2btransport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

func TestR2B4EvidenceSinkBoundary(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	s := &kernel.R2Store{}
	if _, e := NewHandler(nil, dir); e == nil {
		t.Fatal("nil store accepted")
	}
	if _, e := NewHandler(s, filepath.Join(dir, "missing")); e == nil {
		t.Fatal("missing export directory accepted")
	}
	public := filepath.Join(dir, "public")
	if e := os.Mkdir(public, 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(public, 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := NewHandler(s, public); e == nil {
		t.Fatal("public export directory accepted")
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(dir, link); e != nil {
		t.Fatal(e)
	}
	if _, e := NewHandler(s, link); e == nil {
		t.Fatal("symlink sink accepted")
	}
	service, e := NewHandler(s, dir)
	if e != nil {
		t.Fatal(e)
	}
	h := service.(*handler)
	if e = h.writeBundle(nil); e == nil {
		t.Fatal("nil evidence accepted")
	}
	if e = h.writeBundle(&kernel.R2Bundle{ID: "../escape"}); e == nil {
		t.Fatal("invalid bundle path accepted")
	}
	bundle := &kernel.R2Bundle{ID: "bundle_" + strings.Repeat("a", 32), Events: []byte("[]"), Manifest: []byte("{}")}
	if e = h.writeBundle(bundle); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"events.json", "manifest.json"} {
		file := filepath.Join(dir, bundle.ID, name)
		st, e := os.Stat(file)
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("nonprivate evidence file")
		}
		expected := bundle.Events
		if name == "manifest.json" {
			expected = bundle.Manifest
		}
		got, e := os.ReadFile(file)
		if e != nil || string(got) != string(expected) {
			t.Fatal("evidence bytes changed")
		}
	}
	if e = h.writeBundle(bundle); e == nil {
		t.Fatal("duplicate bundle overwritten")
	}
	if e = os.Remove(filepath.Join(dir, bundle.ID, "events.json")); e != nil {
		t.Fatal(e)
	}
	// The directory collision must still fail closed even for an incomplete sink.
	if e = h.writeBundle(bundle); e == nil {
		t.Fatal("partial bundle reused")
	}
	if _, e = os.Stat(filepath.Join(dir, bundle.ID, "events.json")); !os.IsNotExist(e) {
		t.Fatal("partial bundle silently recreated")
	}
}
