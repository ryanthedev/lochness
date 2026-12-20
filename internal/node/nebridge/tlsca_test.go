package nebridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// recordDERPRoots records every Paths.SetTLSRoots (and still applies it).
func recordDERPRoots(t *testing.T) func() [][]byte {
	var (
		mu  sync.Mutex
		got [][]byte
	)
	saved := setDERPRoots
	setDERPRoots = func(c *connmgr.Conn, pem []byte) error {
		mu.Lock()
		got = append(got, pem)
		mu.Unlock()
		return saved(c, pem)
	}
	t.Cleanup(func() { setDERPRoots = saved })
	return func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// DW-2.7: a tls_ca in the bridge config reaches Backend.Up as
// Prefs.TLSCA, so both ControlConnector.SetTLSRoots and
// Paths.SetTLSRoots receive it; a later start without tls_ca passes nil
// and the core hands both the CA stored with the registration (DW-2.6's
// restart behaviour).
func TestP3_DW_2_7_TLSCAReachesBothPorts(t *testing.T) {
	f := newFakeServer(t)
	derpRoots := recordDERPRoots(t)
	ca := tlstest.NewCA(t, "bridge CA").PEM
	caJSON, _ := json.Marshal(string(ca))
	b, _, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","tls_ca":`+string(caJSON))
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	if st := loadState(t, dir); !slices.Equal(st.TLSCA, ca) {
		t.Fatalf("stored state lacks the CA: %+v", st)
	}
	h = startT(t, b, fakeURL, dir, "")
	waitStatus(t, b, h, "Running after a restart", running)
	check(t, b.Stop(h))
	f.mu.Lock()
	control := slices.Clone(f.roots)
	f.mu.Unlock()
	want := [][]byte{ca, ca}
	if !slices.EqualFunc(control, want, slices.Equal) || !slices.EqualFunc(derpRoots(), want, slices.Equal) {
		t.Fatalf("control roots %d %q, DERP roots %d, want the CA twice", len(control), control, len(derpRoots()))
	}
}

// p3p2 follow-up 7: tls_ca "system" drops the stored CA: both ports get
// the system roots (nil) and the stored state no longer holds the CA.
func TestTLSCASystemDropsStored(t *testing.T) {
	f := newFakeServer(t)
	derpRoots := recordDERPRoots(t)
	ca := tlstest.NewCA(t, "bridge CA").PEM
	caJSON, _ := json.Marshal(string(ca))
	b, _, _ := testBridge(t, Options{})
	dir := t.TempDir()
	h := startT(t, b, fakeURL, dir, `,"auth_key":"`+testAuthKey+`","tls_ca":`+string(caJSON))
	waitStatus(t, b, h, "Running", running)
	check(t, b.Stop(h))
	h = startT(t, b, fakeURL, dir, `,"tls_ca":"system"`)
	waitStatus(t, b, h, "Running on the system roots", running)
	check(t, b.Stop(h))
	if st := loadState(t, dir); st.TLSCA != nil {
		t.Fatalf("stored state kept the CA: %+v", st)
	}
	f.mu.Lock()
	control := slices.Clone(f.roots)
	f.mu.Unlock()
	want := [][]byte{ca, nil}
	if !slices.EqualFunc(control, want, slices.Equal) || !slices.EqualFunc(derpRoots(), want, slices.Equal) {
		t.Fatalf("control roots %q, DERP roots %q, want the CA then nil", control, derpRoots())
	}
	if s := (Config{TLSCA: SystemRoots}).String(); !strings.Contains(s, "TLSCA:system ") {
		t.Fatalf("String: %q", s)
	}
}

// DW-2.7: an empty or certificate-less tls_ca is LC_EINVAL at start.
func TestP3_DW_2_7_BadTLSCAInvalid(t *testing.T) {
	newFakeServer(t)
	b, _, _ := testBridge(t, Options{})
	for _, extra := range []string{`,"tls_ca":""`, `,"tls_ca":"no certificate here"`} {
		data := []byte(`{"v":1,"server_url":"` + fakeURL + `","state_dir":"` + t.TempDir() + `"` + extra + `}`)
		if _, err := b.Start(data); !errors.Is(err, ErrInvalid) {
			t.Errorf("Start with %s = %v, want ErrInvalid", extra, err)
		}
	}
}

// String shows a tls_ca as its size, never its PEM text.
func TestConfigStringShowsCASize(t *testing.T) {
	ca := string(tlstest.NewCA(t, "bridge string").PEM)
	c := Config{TLSCA: ca}
	s := fmt.Sprintf("%v %#v", c, c)
	if want := fmt.Sprintf("TLSCA:%d bytes", len(ca)); !strings.Contains(s, want) || strings.Contains(s, "BEGIN CERTIFICATE") {
		t.Fatalf("%q: want %q and no PEM text", s, want)
	}
	if s := (Config{}).String(); !strings.Contains(s, "TLSCA:none") {
		t.Fatalf("no CA: %q", s)
	}
}
