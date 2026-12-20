package cli

import (
	"strings"
	"testing"
)

// p3p2 follow-up 4: --tls-ca is read bounded (tlsroots.ReadFile), so an
// endless file such as /dev/zero is refused at the size limit instead of
// being read into memory before the size check.
func TestAdminTLSCAReadBounded(t *testing.T) {
	h := newHarness()
	h.deps.ParseAdminAddr = fakeParse
	key := writeKeyFile(t, "lnapi-k", 0o600)
	code, _, errOut := h.run("nodes", "list", "--admin-url", "https://h:1", "--api-key-file", key, "--tls-ca", "/dev/zero")
	if code != 1 || !strings.Contains(errOut, "--tls-ca /dev/zero: the CA file is over the 32768-byte limit") {
		t.Fatalf("exit %d, %q", code, errOut)
	}
}
