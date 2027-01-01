// Synthetic-only composition root. Never expose it to a public network.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
	"github.com/piyushdaiya/finserv-agent-gateway/internal/r2btransport"
)

type config struct {
	RequestKey, IdemKey, VerifierKey               string
	Credentials                                    []kernel.R2Credential
	DatabaseDSN                                    string
	FixtureURL, FixtureCA, FixtureCredential       string
	Listen, TLSCert, TLSKey, ExportDir, Repository string
}

// privateConfigInfo is intentionally limited to the supported Linux and macOS
// qualification environments. The private operator file is never read through
// a symlink, device, FIFO or hard link.
func privateConfigInfo(st os.FileInfo) bool {
	native, ok := st.Sys().(*syscall.Stat_t)
	return ok && int64(native.Uid) == int64(os.Geteuid()) && native.Nlink == 1 &&
		st.Mode().IsRegular() && st.Mode().Perm() == 0600 &&
		st.Size() >= 0 && st.Size() <= int64(kernel.MaxJSON)
}
func readConfig(path string) (config, error) {
	var c config
	reject := fmt.Errorf("private config required")
	// The CLI operator selects the absolute, canonical file path; API input
	// cannot select it. Anchor the file lookup in its checked parent directory.
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) == "." || path == string(os.PathSeparator) {
		return c, reject
	}
	parent, name := filepath.Dir(path), filepath.Base(path)
	dir, e := os.Lstat(parent)
	if e != nil || !dir.IsDir() || dir.Mode().Perm()&0022 != 0 {
		return c, reject
	}
	native, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || int64(native.Uid) != int64(os.Geteuid()) {
		return c, reject
	}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return c, reject
	}
	defer root.Close()
	anchored, e := root.Stat(".")
	if e != nil || !os.SameFile(dir, anchored) || anchored.Mode().Perm()&0022 != 0 {
		return c, reject
	}
	before, e := root.Lstat(name)
	if e != nil || !privateConfigInfo(before) {
		return c, reject
	}
	// O_NONBLOCK prevents a concurrent replacement with a FIFO from blocking.
	// O_NOFOLLOW plus the anchored lookup and inode checks deny link substitution.
	f, e := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return c, reject
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !privateConfigInfo(st) || !os.SameFile(before, st) {
		return c, reject
	}
	after, e := root.Lstat(name)
	if e != nil || !privateConfigInfo(after) || !os.SameFile(st, after) {
		return c, reject
	}
	b, e := io.ReadAll(io.LimitReader(f, kernel.MaxJSON+1))
	if e != nil || len(b) > kernel.MaxJSON {
		return c, reject
	}
	if _, e = kernel.Decode(bytes.NewReader(b)); e != nil {
		return c, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	e = d.Decode(&c)
	return c, e
}
func run(args []string) error {
	flags := flag.NewFlagSet("finserv-r2b", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "private synthetic config")
	mode := flags.String("mode", "serve", "migrate or serve")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("invalid options")
	}
	if *path == "" || (*mode != "serve" && *mode != "migrate") {
		return fmt.Errorf("invalid options")
	}
	c, e := readConfig(*path)
	if e != nil {
		return e
	}
	key, e := hex.DecodeString(c.RequestKey)
	if e != nil {
		return e
	}
	idem, e := hex.DecodeString(c.IdemKey)
	if e != nil {
		return e
	}
	verifier, e := hex.DecodeString(c.VerifierKey)
	if e != nil {
		return e
	}
	p, e := kernel.NewR2Profile(os.DirFS(c.Repository), key, idem, verifier, c.Credentials)
	if e != nil {
		return e
	}
	u, e := url.Parse(c.DatabaseDSN)
	role := "finserv_r2b_runtime"
	if *mode == "migrate" {
		role = "finserv_r2b_migrator"
	}
	dbname := regexp.MustCompile(`^/finserv_r2b_test_[0-9a-f]{16}$`)
	if e != nil || u.Scheme != "postgresql" || u.User == nil || u.User.Username() != role || u.Hostname() != "127.0.0.1" || u.Port() != "15433" || !dbname.MatchString(u.Path) || u.RawQuery != "sslmode=disable" || u.Fragment != "" {
		return fmt.Errorf("dedicated tunnel required")
	}
	db, e := sql.Open("pgx", c.DatabaseDSN)
	if e != nil {
		return e
	}
	defer db.Close()
	db.SetMaxOpenConns(16)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if *mode == "migrate" {
		return kernel.MigrateR2(ctx, db, p)
	}
	ca, e := os.ReadFile(c.FixtureCA)
	if e != nil {
		return e
	}
	adapter, e := r2btransport.NewAdapter(r2btransport.AdapterConfig{URL: c.FixtureURL, CAPEM: ca, Credential: c.FixtureCredential})
	if e != nil {
		return e
	}
	s, e := kernel.NewR2Store(ctx, db, p, adapter)
	if e != nil {
		return e
	}
	h, e := r2btransport.NewHandler(s, c.ExportDir)
	if e != nil {
		return e
	}
	host, port, e := net.SplitHostPort(c.Listen)
	if e != nil || host != "127.0.0.1" || port == "" || strings.Contains(port, " ") {
		return fmt.Errorf("loopback required")
	}
	server := &http.Server{Addr: c.Listen, Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	return server.ListenAndServeTLS(c.TLSCert, c.TLSKey)
}
func main() {
	e := run(os.Args[1:])
	if e == flag.ErrHelp {
		fmt.Fprintln(os.Stderr, "usage: finserv-r2b -config PRIVATE_CONFIG [-mode serve|migrate]")
		return
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "HOLD_R2B_STARTUP_OR_SERVICE")
		os.Exit(1)
	}
}
