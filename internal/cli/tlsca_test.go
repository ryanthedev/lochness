package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// DW-2.6: --tls-ca FILE sends the file's certificates in the up request;
// without it none are sent (the daemon keeps the stored CA).
func TestP3_DW_2_6_UpTLSCA(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	ca := tlstest.NewCA(t, "cli CA").PEM
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, ca, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(f, "up", "--server", "https://ctl.example", "--tls-ca", p); code != 0 || !slices.Equal(f.req.TLSCA, ca) {
		t.Fatalf("%d %q, request %+v", code, errOut, f.req)
	}
	if run(f, "up"); f.req.TLSCA != nil {
		t.Fatal("a CA sent without --tls-ca")
	}
}

// p3p2 follow-up 7: --tls-ca system sends tls_ca_system and no PEM, so
// the daemon drops a stored CA; ./system is still a file.
func TestUpTLSCASystem(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up", "--tls-ca", "system"); code != 0 || !f.req.TLSCASystem || f.req.TLSCA != nil {
		t.Fatalf("exit %d %q, request %+v", code, errOut, f.req)
	}
	f = &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up"); code != 0 || f.req.TLSCASystem {
		t.Fatalf("plain up: exit %d %q, request %+v", code, errOut, f.req)
	}
	f = &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up", "--tls-ca", "./system"); code != 1 || !strings.Contains(errOut, "--tls-ca ./system: open") || f.reached {
		t.Fatalf("./system: exit %d %q", code, errOut)
	}
	if code, help, _ := run(&fakeClient{}, "up", "--help"); code != 0 || !strings.Contains(help, `"system" drops a stored CA`) {
		t.Fatalf("help: %d %q", code, help)
	}
}

// A --tls-ca file that is missing, unreadable as a file, too big or holds
// no certificate fails before anything is sent, naming the file.
func TestUpTLSCARefused(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]string{
		filepath.Join(dir, "missing"): "--tls-ca " + filepath.Join(dir, "missing") + ": open",
		"/dev/zero":                   "--tls-ca /dev/zero: the CA file is over the 32768-byte limit", // read bounded, not into memory
		dir:                           "is a directory",
		write("key.pem", []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")): "not a CERTIFICATE",
		write("big.pem", []byte(strings.Repeat(" ", 40<<10))):                                      "over the 32768-byte limit",
	}
	for p, want := range cases {
		f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
		code, _, errOut := run(f, "up", "--tls-ca", p)
		if code != 1 || !strings.Contains(errOut, want) || f.reached {
			t.Errorf("--tls-ca %s: %d %q (reached %v), want %q", p, code, errOut, f.reached, want)
		}
	}
}
