package tlstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	PEM  []byte // Cert as PEM, what --tls-ca and tls_ca take
	key  *ecdsa.PrivateKey
	tb   testing.TB
}

// NewCA returns a new CA named name, valid from an hour ago for a day.
func NewCA(tb testing.TB, name string) *CA {
	tb.Helper()
	k := newKey(tb)
	tmpl := &x509.Certificate{
		SerialNumber: serial(tb), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	check(tb, err)
	c, err := x509.ParseCertificate(der)
	check(tb, err)
	return &CA{Cert: c, PEM: pemOf("CERTIFICATE", der), key: k, tb: tb}
}

// Leaf is a server certificate the CA signed.
type Leaf struct {
	TLS     tls.Certificate
	CertPEM []byte // the leaf certificate (PEM)
	KeyPEM  []byte // its private key (PEM, "EC PRIVATE KEY")
}

// Leaf returns a server certificate for hosts (IP literals become IP SANs,
// anything else DNS SANs).
func (ca *CA) Leaf(hosts ...string) Leaf {
	ca.tb.Helper()
	k := newKey(ca.tb)
	tmpl := &x509.Certificate{
		SerialNumber: serial(ca.tb), Subject: pkix.Name{CommonName: hosts[0]},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &k.PublicKey, ca.key)
	check(ca.tb, err)
	kder, err := x509.MarshalECPrivateKey(k)
	check(ca.tb, err)
	l := Leaf{CertPEM: pemOf("CERTIFICATE", der), KeyPEM: pemOf("EC PRIVATE KEY", kder)}
	l.TLS, err = tls.X509KeyPair(l.CertPEM, l.KeyPEM)
	check(ca.tb, err)
	return l
}

// ServerConfig is a TLS server config with a leaf for hosts, offering
// HTTP/1.1 only (the control and DERP upgrades hijack).
func (ca *CA) ServerConfig(hosts ...string) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{ca.Leaf(hosts...).TLS}, NextProtos: []string{"http/1.1"}}
}

func newKey(tb testing.TB) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(tb, err)
	return k
}

func serial(tb testing.TB) *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	check(tb, err)
	return n
}

// check fails tb on an error.
func check(tb testing.TB, err error) {
	if err != nil {
		tb.Fatal(err)
	}
}

func pemOf(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
