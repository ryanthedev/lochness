package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// DW-2.3: serve --tls-cert/--tls-key serves the control API over HTTPS
// with that certificate (HTTP/1.1 only, since the upgrades hijack); a
// client trusting the CA reads /key; plain HTTP on that port gets no key.
func TestP3_DW_2_3_ServeHTTPS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	want := strings.TrimSpace(mustRun(t, "key", "--state", dir))
	ca := tlstest.NewCA(t, "serve CA")
	leaf := ca.Leaf("127.0.0.1")
	certFile, keyFile := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(certFile, leaf.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, leaf.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s := startServe(t, dir, "--tls-cert", certFile, "--tls-key", keyFile)
	defer s.stop(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.PEM)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}}
	resp, err := c.Get("https://" + s.addr + wire.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sk wire.ServerKey
	if err := json.NewDecoder(resp.Body).Decode(&sk); err != nil || sk.MachineKey.String() != want {
		t.Fatalf("GET /key over TLS = %v, %v; want %s", sk.MachineKey, err, want)
	}
	if resp.ProtoMajor != 1 {
		t.Fatalf("protocol %s: the server must not offer HTTP/2 (upgrades hijack)", resp.Proto)
	}
	if r, err := http.Get("http://" + s.addr + wire.KeyPath); err == nil && r.StatusCode == http.StatusOK {
		r.Body.Close()
		t.Fatal("plain HTTP served the key on the TLS port")
	}
	if _, err := http.Get("https://" + s.addr + wire.KeyPath); err == nil {
		t.Fatal("a client without the CA accepted the certificate")
	}
}

// Certificate files that do not load fail serve before it serves, naming
// the files; one of the two flags alone is a usage error.
func TestServeTLSErrors(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	mustRun(t, "init", "--state", dir)
	missing := filepath.Join(t.TempDir(), "none.pem")
	code, out, errOut := runCapture("serve", "--state", dir, "--listen", "127.0.0.1:0", "--stun-port", "0", "--admin-listen", "off",
		"--tls-cert", missing, "--tls-key", missing)
	if code != 1 || out != "" || !strings.Contains(errOut, "TLS certificate files:") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, _, errOut = runCapture("serve", "--state", dir, "--tls-cert", missing)
	if code != 2 || !strings.Contains(errOut, "--tls-cert and --tls-key go together") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}
