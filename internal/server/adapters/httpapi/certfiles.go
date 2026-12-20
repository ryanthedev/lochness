package httpapi

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/platform/clock"
)

// certCheckEvery is how often a handshake looks at the certificate files.
const certCheckEvery = time.Second

// CertFiles serves the certificate and private key in two PEM files
// (serve --tls-cert, --tls-key) and reloads them when either file
// changes on disk (its size or modification time), so a renewed
// certificate (certbot, a reverse proxy's exporter) is picked up without
// a restart. Handshakes look at the files at most once per second. A
// changed pair that does not load (a half-written file, a certificate
// and key that do not match during a rotation) is logged, once per
// distinct error, and the last good pair is kept. Files that could not
// be read (a stat error) are loaded again once they are back, even
// unchanged, so the outage ends with a "reloaded" line (or the refusal,
// logged again). The key's contents are never logged.
type CertFiles struct {
	certFile, keyFile string
	clock             kclock.Clock
	logf              lf.Func

	mu      sync.Mutex
	cur     *tls.Certificate
	stamp   [2]fileStamp // of cur's files when cur was loaded, or of the pair last refused; zero after a stat error
	checked time.Time    // the last look at the files
	fails   lf.Changed
}

type fileStamp struct {
	size int64
	mod  time.Time
}

// LoadCertFiles loads the pair once (an error if it does not load); clk
// nil = the wall clock.
func LoadCertFiles(certFile, keyFile string, clk kclock.Clock, logf lf.Func) (*CertFiles, error) {
	if clk == nil {
		clk = clock.Real{}
	}
	c := &CertFiles{certFile: certFile, keyFile: keyFile, clock: clk, logf: lf.Or(logf)}
	st, err := c.stamps()
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("TLS certificate %s and key %s: %w", certFile, keyFile, err)
	}
	c.cur, c.stamp, c.checked = &cert, st, clk.Now()
	return c, nil
}

func (c *CertFiles) stamps() ([2]fileStamp, error) {
	var st [2]fileStamp
	for i, name := range []string{c.certFile, c.keyFile} {
		fi, err := os.Stat(name)
		if err != nil {
			return st, fmt.Errorf("TLS certificate files: %w", err)
		}
		st[i] = fileStamp{fi.Size(), fi.ModTime()}
	}
	return st, nil
}

// GetCertificate is tls.Config.GetCertificate: the current pair, after a
// reload when the files changed.
func (c *CertFiles) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now := c.clock.Now(); now.Sub(c.checked) >= certCheckEvery {
		c.checked = now
		c.reload()
	}
	return c.cur, nil
}

// reload loads the pair when a file changed since the last load or
// refusal. c.mu is held.
func (c *CertFiles) reload() {
	st, err := c.stamps()
	if err == nil && st == c.stamp {
		return
	}
	if err == nil {
		c.stamp = st // a refused pair is not retried until it changes again
		var cert tls.Certificate
		if cert, err = tls.LoadX509KeyPair(c.certFile, c.keyFile); err == nil {
			c.cur = &cert
			c.fails.Recover()
			c.logf("httpapi: reloaded the TLS certificate %s", c.certFile)
			return
		}
	} else {
		// Files that come back unchanged are loaded again, not skipped as
		// seen: the load then ends the stat failure (Recover, or a refusal
		// logged as the new error), so the next identical stat error is
		// logged rather than taken for a repeat.
		c.stamp = [2]fileStamp{}
	}
	if log, _ := c.fails.Fail(err); log {
		c.logf("httpapi: keeping the TLS certificate loaded before: %v", err)
	}
}

// TLSConfig is a server config over c: TLS 1.2 or later, HTTP/1.1 only
// (the control and DERP upgrades hijack the connection, which HTTP/2
// cannot).
func (c *CertFiles) TLSConfig() *tls.Config {
	return &tls.Config{GetCertificate: c.GetCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
}
