package control

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// newTLSFakeServer is newFakeServer behind TLS with a certificate for
// 127.0.0.1 from a new test CA, whose PEM it returns.
func newTLSFakeServer(t *testing.T) (*fakeServer, string, []byte) {
	k := key.NewMachine()
	f := &fakeServer{noiseKey: k, advertise: k.Public()}
	ca := tlstest.NewCA(t, "control test CA")
	ts := httptest.NewUnstartedServer(f)
	ts.TLS = ca.ServerConfig("127.0.0.1")
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes are the point of some tests
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return f, ts.URL, ca.PEM
}

// DW-2.6: an https server URL makes the raw upgrade path run over TLS:
// tls.Client over Options.Dial, then the upgrade write, the 101, the
// Noise handshake, register and map; /key comes over the same TLS. The
// roots come from SetTLSRoots.
func TestP3_DW_2_6_HTTPSRoundTrip(t *testing.T) {
	for _, oneWrite := range []bool{false, true} { // 101 and msg2 in one TLS record
		f, url, ca := newTLSFakeServer(t)
		f.answer, f.oneWrite = okAnswer, oneWrite
		var dials []string
		c := New(Options{Machine: key.NewMachine(), Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials = append(dials, addr)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}})
		if err := c.SetTLSRoots(ca); err != nil {
			t.Fatal(err)
		}
		u, err := c.CanonicalURL(url)
		if err != nil || !strings.HasPrefix(u, "https://127.0.0.1:") {
			t.Fatalf("CanonicalURL(%s) = %q, %v", url, u, err)
		}
		k, err := c.FetchServerKey(context.Background(), u)
		if err != nil || k != tskey.FromMachine(f.advertise) {
			t.Fatalf("FetchServerKey over TLS = %v, %v", k, err)
		}
		cl := c.Client(u, k)
		resp, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey, AuthKey: "good"})
		if err != nil || !resp.Authorized {
			t.Fatalf("Register over TLS = %+v, %v", resp, err)
		}
		var got *wire.MapResponse
		if err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(nm *wire.MapResponse) error { got = nm; return nil }); err != nil {
			t.Fatal(err)
		}
		if got == nil || got.Self.ID != selfNode.ID {
			t.Fatalf("map = %+v", got)
		}
		if len(dials) != 3 || dials[0] != strings.TrimPrefix(u, "https://") {
			t.Fatalf("dials %v: every call goes through Options.Dial", dials)
		}
	}
}

// DW-2.3/2.6: without the CA (system roots) an https server with a
// private certificate is refused on /key and on calls, and a PEM of
// another CA is refused as well; equal failure on both paths.
func TestP3_DW_2_6_HTTPSWithoutCARefused(t *testing.T) {
	f, url, _ := newTLSFakeServer(t)
	f.answer = okAnswer
	otherCA := tlstest.NewCA(t, "another CA").PEM
	for name, roots := range map[string][]byte{"system roots": nil, "another CA": otherCA} {
		c := New(Options{Machine: key.NewMachine()})
		if err := c.SetTLSRoots(roots); err != nil {
			t.Fatal(err)
		}
		u, _ := c.CanonicalURL(url)
		if _, err := c.FetchServerKey(context.Background(), u); err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("%s: FetchServerKey = %v, want a certificate error", name, err)
		}
		_, err := c.Client(u, tskey.FromMachine(f.advertise)).Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		if err == nil || !strings.Contains(err.Error(), ": TLS: tls: failed to verify certificate") {
			t.Errorf("%s: Register = %v, want a TLS verification error", name, err)
		}
	}
	if f.keyFetches != 0 {
		t.Fatalf("%d /key answers reached a client that refused the certificate", f.keyFetches)
	}
}

// A pinned key is still required over TLS: a server whose Noise key is
// not the pin, while /key over verified TLS offers that other key, is a
// ServerKeyChangedError (the refusal path), not a re-pin.
func TestP3_DW_2_6_PinStillCheckedOverTLS(t *testing.T) {
	f, url, ca := newTLSFakeServer(t)
	f.answer = okAnswer
	c := New(Options{Machine: key.NewMachine()})
	if err := c.SetTLSRoots(ca); err != nil {
		t.Fatal(err)
	}
	pinned := tskey.FromMachine(key.NewMachine().Public())
	_, err := c.Client(url, pinned).Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
	var kc core.ServerKeyChangedError
	if !errors.As(err, &kc) || kc.Pinned != pinned || kc.Offered != tskey.FromMachine(f.advertise) {
		t.Fatalf("Register with another pin over TLS = %v", err)
	}
}

func TestSetTLSRoots(t *testing.T) {
	c := New(Options{Machine: key.NewMachine()})
	for name, pem := range map[string][]byte{
		"empty":       {},
		"private key": []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"garbage":     []byte("not a pem"),
	} {
		if err := c.SetTLSRoots(pem); err == nil || !strings.HasPrefix(err.Error(), "control: ") {
			t.Errorf("%s: SetTLSRoots = %v", name, err)
		}
	}
	if c.roots != nil {
		t.Fatal("a refused PEM changed the roots")
	}
	if err := c.SetTLSRoots(tlstest.NewCA(t, "x").PEM); err != nil || c.roots == nil {
		t.Fatalf("SetTLSRoots = %v", err)
	}
	if err := c.SetTLSRoots(nil); err != nil || c.roots != nil {
		t.Fatalf("SetTLSRoots(nil) = %v; roots %v, want the system roots", err, c.roots)
	}
}

// tlsDial: a bad address and a failed dial are reported as such.
func TestTLSDialErrors(t *testing.T) {
	c := New(Options{Machine: key.NewMachine(), Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("no route")
	}})
	if _, err := c.tlsDial(context.Background(), "tcp", "no-port"); err == nil || !strings.Contains(err.Error(), "missing port") {
		t.Errorf("tlsDial(no-port) = %v", err)
	}
	if _, err := c.tlsDial(context.Background(), "tcp", "h:443"); err == nil || err.Error() != "no route" {
		t.Errorf("tlsDial with a failing Dial = %v", err)
	}
	u, err := canonical("https://h")
	if err != nil || hostport(u) != "h:443" {
		t.Errorf("hostport(https://h) = %s, %v", hostport(u), err)
	}
}
