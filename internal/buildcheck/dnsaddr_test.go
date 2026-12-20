package buildcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// fixedServiceAddr matches real Tailscale's MagicDNS address written as
// text or as four bytes. Assembled here so this test file is the only
// place that spells it.
var fixedServiceAddr = regexp.MustCompile(`\b100\.100\.100\.100\b|\b100,\s*100,\s*100,\s*100\b`)

// DW-5.6: no non-test Go file names 100.100.100.100: the MagicDNS
// address is the server's setting (init --dns-addr, sent as
// DNSConfig.ServiceAddr), never a constant, because real Tailscale owns
// that address on the same host.
func TestP3_DW_5_6_NoFixedServiceAddr(t *testing.T) {
	_, files, err := load(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if f.test {
			continue
		}
		data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(f.rel)))
		if err != nil {
			t.Fatal(err)
		}
		checked++
		if loc := fixedServiceAddr.FindIndex(data); loc != nil {
			t.Errorf("%s names %q: the MagicDNS address comes from the applied DNSConfig", f.rel, data[loc[0]:loc[1]])
		}
	}
	if checked < 100 {
		t.Fatalf("only %d non-test files read: is the module root right?", checked)
	}
	for s, want := range map[string]bool{"100.100.100.100": true, "{100, 100, 100, 100}": true, "100.100.100.1000": false, "100.127.255.254": false} {
		if fixedServiceAddr.MatchString(s) != want {
			t.Errorf("pattern on %q: %v", s, !want)
		}
	}
}
