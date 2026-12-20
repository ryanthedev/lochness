package adminapi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// With TLS a non-loopback IP literal is a "tls" address; without, it is
// refused; a name is refused either way; loopback stays plain tcp.
func TestParseListenAddrTLS(t *testing.T) {
	for s, want := range map[string]Addr{
		"192.0.2.1:9443":  {"tls", "192.0.2.1:9443"},
		"[2001:db8::1]:1": {"tls", "[2001:db8::1]:1"},
		"0.0.0.0:9443":    {"tls", "0.0.0.0:9443"},
		"127.0.0.1:9443":  {"tcp", "127.0.0.1:9443"},
	} {
		if got, err := ParseListenAddr(s, true); err != nil || got != want {
			t.Errorf("ParseListenAddr(%s, true) = %v, %v; want %v", s, got, err, want)
		}
		if want.Network == "tls" {
			if _, err := ParseListenAddr(s, false); !errors.Is(err, ErrNotLoopback) {
				t.Errorf("ParseListenAddr(%s, false) = %v", s, err)
			}
		}
	}
	if _, err := ParseListenAddr("admin.example:9443", true); !errors.Is(err, ErrNotLoopback) {
		t.Errorf("a name with TLS: %v", err)
	}
}

// A "tls" address is served with the config, which it needs; a client
// trusting the CA completes the handshake.
func TestListenTLS(t *testing.T) {
	ca := tlstest.NewCA(t, "admin")
	if _, err := Listen(Addr{"tls", "127.0.0.1:0"}, nil); !errors.Is(err, ErrNotLoopback) {
		t.Fatalf("tls without a config: %v", err)
	}
	if _, err := Listen(Addr{"tls", "admin.example:0"}, ca.ServerConfig("127.0.0.1")); !errors.Is(err, ErrNotLoopback) {
		t.Fatalf("tls on a name: %v", err)
	}
	if _, err := Listen(Addr{"tls", "192.0.2.255:0"}, ca.ServerConfig("127.0.0.1")); err == nil {
		t.Fatal("bound an address this host does not have")
	}
	ln, err := Listen(Addr{"tls", "127.0.0.1:0"}, ca.ServerConfig("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.PEM)
	c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
