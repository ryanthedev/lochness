package httpapi

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

func writePair(t *testing.T, dir string, l tlstest.Leaf, at time.Time) (cert, key string) {
	t.Helper()
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for p, data := range map[string][]byte{cert: l.CertPEM, key: l.KeyPEM} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

func leafOf(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	return string(c.Certificate[0])
}

// The pair is reloaded once a file changes (seen at most once a second);
// a changed pair that does not load keeps the last good one and is
// logged once per error; a missing file likewise.
func TestCertFilesReload(t *testing.T) {
	ca := tlstest.NewCA(t, "srv")
	dir := t.TempDir()
	l1, l2 := ca.Leaf("127.0.0.1"), ca.Leaf("127.0.0.1")
	t0 := time.Unix(1e9, 0)
	certFile, keyFile := writePair(t, dir, l1, t0)
	clk := kclock.NewFake(t0)
	var logs logtest.Recorder
	c, err := LoadCertFiles(certFile, keyFile, clk, logs.Logf)
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		cert, err := c.TLSConfig().GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		return leafOf(t, cert)
	}
	first := get()
	writePair(t, dir, l2, t0.Add(time.Minute))
	if get() != first {
		t.Fatal("reloaded within a second of the last look")
	}
	clk.Advance(time.Second)
	second := get()
	if second == first || !logs.Has("reloaded the TLS certificate") {
		t.Fatalf("not reloaded; logs %q", logs.Lines())
	}
	// A rotation caught half way: the new certificate with the old key.
	if err := os.WriteFile(certFile, l1.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, l2.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		clk.Advance(time.Second)
		if get() != second {
			t.Fatal("a mismatched pair replaced the good one")
		}
	}
	if n := countHas(logs.Lines(), "keeping the TLS certificate loaded before"); n != 1 {
		t.Fatalf("%d refusal lines, want 1: %q", n, logs.Lines())
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	if get() != second || countHas(logs.Lines(), "keeping the TLS certificate loaded before") != 2 {
		t.Fatalf("missing key: logs %q", logs.Lines())
	}
	writePair(t, dir, l1, t0.Add(2*time.Minute))
	clk.Advance(time.Second)
	if get() != first {
		t.Fatal("the fixed pair was not loaded")
	}
	for _, l := range logs.Lines() {
		if strings.Contains(l, "PRIVATE KEY") {
			t.Fatalf("a key in the log: %q", l)
		}
	}
	if cfg := c.TLSConfig(); cfg.MinVersion != tls.VersionTLS12 || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("config %+v", cfg)
	}
}

// p3p2 follow-up 6: files that vanish and come back unchanged (same size
// and time) end the failure, so a later identical stat error is logged
// again rather than taken for a repeat; the same holds when they come
// back as a pair that was refused before.
func TestCertFilesStatErrorRecovers(t *testing.T) {
	ca := tlstest.NewCA(t, "srv")
	dir := t.TempDir()
	l1, l2 := ca.Leaf("127.0.0.1"), ca.Leaf("127.0.0.1")
	t0 := time.Unix(1e9, 0)
	certFile, keyFile := writePair(t, dir, l1, t0)
	clk := kclock.NewFake(t0)
	var logs logtest.Recorder
	c, err := LoadCertFiles(certFile, keyFile, clk, logs.Logf)
	if err != nil {
		t.Fatal(err)
	}
	look := func() {
		t.Helper()
		clk.Advance(time.Second)
		if _, err := c.GetCertificate(nil); err != nil {
			t.Fatal(err)
		}
	}
	missing := func() int {
		return countHas(logs.Lines(), "keeping the TLS certificate loaded before: TLS certificate files:")
	}
	vanish := func() {
		t.Helper()
		if err := os.Remove(keyFile); err != nil {
			t.Fatal(err)
		}
		look()
	}
	vanish()
	writePair(t, dir, l1, t0) // back, byte for byte and with the same times
	look()
	vanish()
	if n := missing(); n != 2 {
		t.Fatalf("%d missing-file lines, want 2 (one per outage): %q", n, logs.Lines())
	}
	// The same with a refused pair: l2's certificate with l1's key, each
	// time with the same size and times.
	refusedPair := func() {
		t.Helper()
		writePair(t, dir, l1, t0.Add(time.Minute))
		if err := os.WriteFile(certFile, l2.CertPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(certFile, t0.Add(time.Minute), t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		look()
	}
	refused := func() int { return countHas(logs.Lines(), "private key does not match") }
	refusedPair()
	vanish()
	refusedPair()
	vanish()
	if r, n := refused(), missing(); r != 2 || n != 4 {
		t.Fatalf("refused %d, missing %d lines, want 2 and 4: %q", r, n, logs.Lines())
	}
}

func countHas(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func TestLoadCertFilesErrors(t *testing.T) {
	ca := tlstest.NewCA(t, "srv")
	dir := t.TempDir()
	certFile, keyFile := writePair(t, dir, ca.Leaf("127.0.0.1"), time.Now())
	if _, err := LoadCertFiles(filepath.Join(dir, "none"), keyFile, nil, nil); err == nil || !strings.Contains(err.Error(), "TLS certificate files:") {
		t.Errorf("missing cert: %v", err)
	}
	other := ca.Leaf("127.0.0.1")
	if err := os.WriteFile(keyFile, other.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCertFiles(certFile, keyFile, nil, nil); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("mismatched pair: %v", err)
	}
	if c, err := LoadCertFiles(certFile, certFile, nil, nil); err == nil || c != nil {
		t.Errorf("a certificate as the key: %v", err)
	}
}
