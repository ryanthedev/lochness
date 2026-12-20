package tlsroots

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

func TestParse(t *testing.T) {
	a, b := tlstest.NewCA(t, "a"), tlstest.NewCA(t, "b")
	if p, err := Parse(nil); p != nil || err != nil {
		t.Fatalf("Parse(nil) = %v, %v; want the system roots", p, err)
	}
	for name, data := range map[string][]byte{
		"one":    a.PEM,
		"two":    append(append([]byte{}, a.PEM...), b.PEM...),
		"padded": append(append([]byte("\n  \n"), a.PEM...), "\n\n"...),
	} {
		p, err := Parse(data)
		if err != nil || p == nil {
			t.Errorf("%s: Parse = %v, %v", name, p, err)
		}
	}
	two, _ := Parse(append(append([]byte{}, a.PEM...), b.PEM...))
	if one, _ := Parse(a.PEM); two.Equal(one) {
		t.Error("a two-CA pool equals a one-CA pool")
	}
	key := []byte("-----BEGIN EC PRIVATE KEY-----\nc2VjcmV0LWtleS1ieXRlcw==\n-----END EC PRIVATE KEY-----\n")
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"empty":       {[]byte{}, ErrNoCertificate.Error()},
		"white space": {[]byte(" \n"), ErrNoCertificate.Error()},
		"not pem":     {[]byte("hello"), "data that is no PEM block after 0 certificates"},
		"trailing":    {append(append([]byte{}, a.PEM...), "junk"...), "data that is no PEM block after 1 certificates"},
		"private key": {append(append([]byte{}, a.PEM...), key...), `block 2 is a "EC PRIVATE KEY", not a CERTIFICATE`},
		"bad cert":    {[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "certificate 1:"},
		"too big":     {bytes.Repeat([]byte(" "), MaxPEM+1), "over the 32768-byte limit"},
	} {
		p, err := Parse(c.data)
		if p != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Parse = %v, %v; want %q", name, p, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "c2VjcmV0") {
			t.Errorf("%s: the error shows block contents: %v", name, err)
		}
	}
	if _, err := Parse([]byte{}); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("empty: %v is not ErrNoCertificate", err)
	}
}

// p3p2 follow-up 4: ReadFile reads at most MaxPEM+1 bytes, refusing a
// bigger (or endless) file; an empty file is no certificate, not the
// system roots; the PEM and its pool come back for a good file.
func TestReadFile(t *testing.T) {
	ca := tlstest.NewCA(t, "a")
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	data, pool, err := ReadFile(write("ca.pem", ca.PEM))
	if err != nil || !bytes.Equal(data, ca.PEM) || pool == nil {
		t.Fatalf("ReadFile = %d bytes, %v, %v", len(data), pool, err)
	}
	limit := append(bytes.Repeat([]byte("\n"), MaxPEM-len(ca.PEM)), ca.PEM...)
	if _, _, err := ReadFile(write("limit.pem", limit)); err != nil {
		t.Errorf("a MaxPEM-byte file: %v", err)
	}
	for name, c := range map[string]struct {
		path, want string
	}{
		"missing": {filepath.Join(dir, "none"), "no such file"},
		"dir":     {dir, "is a directory"},
		"big":     {write("big.pem", append(limit, ' ')), "the CA file is over the 32768-byte limit"},
		"endless": {"/dev/zero", "the CA file is over the 32768-byte limit"},
		"empty":   {write("empty.pem", nil), ErrNoCertificate.Error()},
		"not pem": {write("x.pem", []byte("hello")), "no PEM block"},
	} {
		data, pool, err := ReadFile(c.path)
		if data != nil || pool != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ReadFile = %q, %v, %v; want %q", name, data, pool, err, c.want)
		}
	}
}
