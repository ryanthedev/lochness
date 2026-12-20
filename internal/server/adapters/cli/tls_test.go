package cli

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// DW-2.3: with --tls-cert and --tls-key, Serve gets both files and the
// DERP relay is advertised with Scheme https on the same listener.
func TestP3_DW_2_3_ServeTLSAdvertisesHTTPS(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	h.serveOnce(t, "192.0.2.7:8443", func(cfg ServeConfig) {
		if cfg.TLSCert != "/c.pem" || cfg.TLSKey != "/k.pem" {
			t.Fatalf("cert %q key %q", cfg.TLSCert, cfg.TLSKey)
		}
		n := netmapDERP(t, cfg.Core, 1).Regions[900].Nodes[0]
		if n.Scheme != "https" || n.Port != 8443 {
			t.Fatalf("DERP node %+v, want https on 8443", n)
		}
	}, "--state", dir, "--listen", "192.0.2.7:0", "--tls-cert", "/c.pem", "--tls-key", "/k.pem")
}

func TestServeTLSFlagsTogether(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	for _, args := range [][]string{{"--tls-cert", "/c.pem"}, {"--tls-key", "/k.pem"}} {
		code, _, errOut := h.run(append([]string{"serve", "--state", dir}, args...)...)
		if code != 2 || !strings.Contains(errOut, "--tls-cert and --tls-key go together") {
			t.Errorf("%v: exit %d, %q", args, code, errOut)
		}
	}
}

// An https --admin-url is verified against --tls-ca for the URL's host
// before the bearer key goes out; without the CA (system roots) or with
// another CA the call fails and the server never sees the key.
func TestAdminURLHTTPS(t *testing.T) {
	ca := tlstest.NewCA(t, "admin CA")
	var mu sync.Mutex
	var auths []string
	var redirect bool
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		redir := redirect
		mu.Unlock()
		if redir {
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
			return
		}
		if r.URL.Path != wire.AdminPathNodes {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "[]")
	}))
	ts.TLS = ca.ServerConfig("127.0.0.1")
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	key := writeKeyFile(t, "lnapi-k", 0o600)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.pem")
	if err := os.WriteFile(other, tlstest.NewCA(t, "other").PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	url := ts.URL // https://127.0.0.1:PORT
	for _, extra := range [][]string{nil, {"--tls-ca", other}} {
		if code, _, errOut := h.run(append([]string{"nodes", "list", "--admin-url", url, "--api-key-file", key}, extra...)...); code != 1 || !strings.Contains(errOut, "certificate") {
			t.Fatalf("%v: exit %d, %q", extra, code, errOut)
		}
	}
	if len(auths) != 0 {
		t.Fatalf("the key reached a server the client did not trust: %q", auths)
	}
	if code, _, errOut := h.run("nodes", "list", "--admin-url", url, "--api-key-file", key, "--tls-ca", caFile); code != 0 {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	if len(auths) != 1 || auths[0] != "Bearer lnapi-k" {
		t.Fatalf("auth headers %q", auths)
	}
	mu.Lock()
	redirect = true // a redirect is not followed: the key goes nowhere else
	mu.Unlock()
	if code, _, errOut := h.run("nodes", "list", "--admin-url", url, "--api-key-file", key, "--tls-ca", caFile); code != 1 || !strings.Contains(errOut, "302") {
		t.Fatalf("redirect: exit %d, %q", code, errOut)
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(bad, []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := h.run("nodes", "list", "--admin-url", url, "--api-key-file", key, "--tls-ca", bad); code != 1 || !strings.Contains(errOut, "no PEM block") {
		t.Fatalf("bad CA: exit %d, %q", code, errOut)
	}
}

// With --tls-cert a non-loopback IP --admin-listen is accepted (served
// over TLS); without it, refused.
func TestAdminListenNonLoopbackNeedsTLS(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	dir := h.initState(t)
	code, _, errOut := h.run("serve", "--state", dir, "--listen", "192.0.2.7:0", "--admin-listen", "192.0.2.1:9443")
	if code != 2 || !strings.Contains(errOut, "--admin-listen: not loopback") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
	h.serveOnce(t, "192.0.2.7:8443", func(cfg ServeConfig) {
		if cfg.AdminNetwork != "tls" || cfg.AdminAddress != "192.0.2.1:9443" {
			t.Fatalf("admin %s %s", cfg.AdminNetwork, cfg.AdminAddress)
		}
	}, "--state", dir, "--listen", "192.0.2.7:0", "--tls-cert", "/c", "--tls-key", "/k", "--admin-listen", "192.0.2.1:9443")
}
