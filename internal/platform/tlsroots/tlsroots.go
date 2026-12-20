package tlsroots

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// MaxPEM bounds a CA bundle: it fits a local API request (64 KiB, base64)
// with room to spare, and is far above any real private CA chain.
const MaxPEM = 32 << 10

// ErrNoCertificate: the PEM holds no certificate.
var ErrNoCertificate = errors.New("no certificate in the CA PEM")

// Parse returns the pool of the certificates in data; nil data is a nil
// pool (the system roots). Every block must be a CERTIFICATE that parses,
// nothing but white space may sit outside blocks, and at least one block
// must be there.
func Parse(data []byte) (*x509.CertPool, error) {
	if data == nil {
		return nil, nil
	}
	if len(data) > MaxPEM {
		return nil, fmt.Errorf("the CA PEM is %d bytes, over the %d-byte limit", len(data), MaxPEM)
	}
	pool := x509.NewCertPool()
	n := 0
	for rest := data; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return nil, fmt.Errorf("the CA PEM has data that is no PEM block after %d certificates", n)
			}
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the CA PEM's block %d is a %q, not a CERTIFICATE", n+1, b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the CA PEM's certificate %d: %w", n+1, err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, ErrNoCertificate
	}
	return pool, nil
}

// ReadFile reads a CA file (--tls-ca) and parses it: its PEM and pool.
// It reads at most MaxPEM+1 bytes, so a huge file (or /dev/zero) is
// refused without being read into memory. An empty file is an error
// (ErrNoCertificate), never the system roots.
func ReadFile(path string) ([]byte, *x509.CertPool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close() // drop: a read-only file; the read's own error is checked
	data, err := io.ReadAll(io.LimitReader(f, MaxPEM+1))
	switch {
	case err != nil:
		return nil, nil, err
	case len(data) > MaxPEM:
		return nil, nil, fmt.Errorf("the CA file is over the %d-byte limit", MaxPEM)
	}
	pool, err := Parse(data) // data is not nil: io.ReadAll returns an empty slice for an empty file
	if err != nil {
		return nil, nil, err
	}
	return data, pool, nil
}
