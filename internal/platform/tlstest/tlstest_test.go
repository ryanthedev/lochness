package tlstest

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
)

func TestLeafChainsToCA(t *testing.T) {
	ca := NewCA(t, "test CA")
	l := ca.Leaf("127.0.0.1", "ctl.example")
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.PEM) {
		t.Fatal("CA PEM does not parse")
	}
	leaf, err := x509.ParseCertificate(l.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "ctl.example"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: host}); err != nil {
			t.Errorf("leaf for %s: %v", host, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: x509.NewCertPool(), DNSName: "ctl.example"}); err == nil {
		t.Error("leaf verified without its CA")
	}
	cfg := ca.ServerConfig("127.0.0.1")
	if len(cfg.Certificates) != 1 || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Errorf("ServerConfig = %+v", cfg)
	}
	if _, err := tls.X509KeyPair(l.CertPEM, l.KeyPEM); err != nil {
		t.Error(err)
	}
}

type fatalTB struct {
	testing.TB
	msg string
}

func (f *fatalTB) Fatal(args ...any) { f.msg = args[0].(error).Error() }

func TestMustFails(t *testing.T) {
	f := &fatalTB{TB: t}
	check(f, errors.New("boom"))
	if f.msg != "boom" {
		t.Fatalf("fatal %q", f.msg)
	}
}
