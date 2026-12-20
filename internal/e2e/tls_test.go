package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
)

// DW-2.3 (rootless half; lab/scenarios/tls.sh is the privileged one): a
// server serving HTTPS with a test CA's certificate; nodes given the CA
// register over verified TLS and relay over TLS DERP (no UDP between
// them); with an https URL and no server key the key fetched over TLS is
// pinned; a node without the CA is refused before anything is saved.
func TestP3_DW_2_3_TLSControlAndDERP(t *testing.T) {
	ca := tlstest.NewCA(t, "e2e CA")
	c := Start(t, Options{Nodes: 2, Listen: isolated, TLS: ca})
	if !strings.HasPrefix(c.URL, "https://") {
		t.Fatalf("URL %s", c.URL)
	}
	a, b := c.Node(0), c.Node(1)
	waitPeers(t, c, 1, 5*time.Second)
	mustPing(t, a, selfIP(t, b))
	mustPing(t, b, selfIP(t, a))
	for _, n := range []*Node{a, b} {
		if p := peerPath(n); p.Kind != localapi.PathDERP {
			t.Fatalf("peer path %+v, want derp", p)
		}
		st, err := n.states.Load(context.Background())
		if err != nil || st.ServerKey != c.Key || !slices.Equal(st.TLSCA, ca.PEM) || !strings.HasPrefix(st.ServerURL, "https://") {
			t.Fatalf("state %+v, %v; want the pin fetched over TLS and the CA", st, err)
		}
	}
	// No CA: the system roots do not know the test CA.
	n := c.openNode(2, t.TempDir())
	err := n.backend.Up(context.Background(), nodecore.Prefs{ServerURL: c.URL, AuthKey: c.AuthKey})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("Up without the CA = %v", err)
	}
	if st, _ := n.states.Load(context.Background()); st.NodeID != 0 || !st.ServerKey.IsZero() {
		t.Fatalf("a refused TLS server left state %+v", st)
	}
	// Another CA is refused too.
	n2 := c.openNode(3, t.TempDir())
	err = n2.backend.Up(context.Background(), nodecore.Prefs{ServerURL: c.URL, AuthKey: c.AuthKey, TLSCA: tlstest.NewCA(t, "other").PEM})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("Up with another CA = %v", err)
	}
}

// DW-2.3/2.6: over verified TLS, the pin is still checked: the server
// restarted under a new key is refused with both fingerprints and retried
// against the pin, never re-pinned.
func TestP3_DW_2_6_KeyChangeOverTLSRefused(t *testing.T) {
	ca := tlstest.NewCA(t, "e2e CA")
	c := Start(t, Options{Nodes: 1, TLS: ca})
	n := c.Node(0)
	pinned := c.Key
	c.RestartServerNewKey()
	poll.Until(t, 20*time.Second, "the key change warning", func() bool {
		return n.Backend().Status().OfferedServerKey == c.Key
	}, func() string { return fmt.Sprintf("status %+v", n.Backend().Status()) })
	st := n.Backend().Status()
	if st.ServerKey != pinned || !strings.Contains(st.Warning, pinned.String()) || !strings.Contains(st.Warning, c.Key.String()) {
		t.Fatalf("status %+v: want both fingerprints and the old pin kept", st)
	}
	if saved, _ := n.states.Load(context.Background()); saved.ServerKey != pinned {
		t.Fatalf("re-pinned: %+v", saved)
	}
}

// DW-2.6 e2e: a node registered over http moves to https on the same host
// and port (the server turned TLS on): with the key unchanged it keeps its
// node ID and addresses (sameServer over real TLS); the CA it was given
// survives a daemon restart; with a changed key it is refused with both
// fingerprints; another port is a URL change.
func TestP3_DW_2_6_HTTPToHTTPSMove(t *testing.T) {
	ca := tlstest.NewCA(t, "e2e CA")
	c := Start(t, Options{Nodes: 2})
	a := c.Node(0)
	before := a.Backend().Status().Self
	httpURL := c.URL
	c.ServeTLS(ca)
	if c.URL != "https://"+strings.TrimPrefix(httpURL, "http://") {
		t.Fatalf("URL %s after TLS, was %s", c.URL, httpURL)
	}
	for i := range 2 {
		if err := c.Node(i).Backend().Up(context.Background(), nodecore.Prefs{ServerURL: c.URL, TLSCA: ca.PEM}); err != nil {
			t.Fatalf("node %d: Up on https: %v", i, err)
		}
	}
	after := a.Backend().Status().Self
	if after.ID != before.ID || !slices.Equal(after.Addresses, before.Addresses) {
		t.Fatalf("moved to https: self %+v, was %+v", after, before)
	}
	waitPeers(t, c, 1, 5*time.Second)
	mustPing(t, a, selfIP(t, c.Node(1)))
	// A daemon restart: Up with no prefs uses the stored URL and CA.
	a = c.Restart(0)
	if st := a.Backend().Status(); st.BackendState != localapi.StateRunning || st.Self.ID != before.ID {
		t.Fatalf("after a restart %+v", st)
	}
	saved, _ := a.states.Load(context.Background())
	if saved.ServerURL != c.URL || !slices.Equal(saved.TLSCA, ca.PEM) {
		t.Fatalf("state %+v", saved)
	}
	// Another port is another server.
	ap := netip.MustParseAddrPort(strings.TrimPrefix(c.URL, "https://"))
	other := fmt.Sprintf("https://%s", netip.AddrPortFrom(ap.Addr(), ap.Port()^1))
	err := a.Backend().Up(context.Background(), nodecore.Prefs{ServerURL: other})
	if !errors.Is(err, nodecore.ErrServerChanged) {
		t.Fatalf("Up on another port = %v, want ErrServerChanged", err)
	}
}

// DW-2.6 e2e, the changed-key half: an http node moves to https while the
// server also changed its key; the move is refused with both fingerprints
// and the node keeps retrying against its pin.
func TestP3_DW_2_6_HTTPToHTTPSWithNewKeyRefused(t *testing.T) {
	ca := tlstest.NewCA(t, "e2e CA")
	c := Start(t, Options{Nodes: 1})
	n := c.Node(0)
	pinned := c.Key
	c.opts.TLS = ca
	c.RestartServerNewKey()
	err := n.Backend().Up(context.Background(), nodecore.Prefs{ServerURL: c.URL, TLSCA: ca.PEM})
	var kc nodecore.ServerKeyChangedError
	if !errors.As(err, &kc) || kc.Pinned != pinned || kc.Offered != c.Key {
		t.Fatalf("Up = %v, want a key change from %v to %v", err, pinned, c.Key)
	}
	if st := n.Backend().Status(); st.BackendState != localapi.StateStarting || !strings.Contains(st.Warning, pinned.String()) {
		t.Fatalf("status %+v: want retrying against the pin", st)
	}
}

// DW-2.7 e2e: the bridge node registers with an https server whose
// certificate the bridge config's tls_ca signed, relays to a peer over
// TLS DERP, and after a restart without tls_ca still connects (the stored
// CA); a bridge without tls_ca is refused by TLS.
func TestP3_DW_2_7_BridgeOverTLS(t *testing.T) {
	ca := tlstest.NewCA(t, "bridge CA")
	c := Start(t, Options{Nodes: 1, TLS: ca})
	caJSON, err := json.Marshal(string(ca.PEM))
	check(t, err)
	bn := newBridgeNode(t, c)
	h := bn.start(c.URL, fmt.Sprintf(`,"auth_key":%q,"tls_ca":%s`, c.AuthKey, caJSON))
	if st := bn.waitRunning(h, 1); st.ServerKey != c.Key {
		t.Fatalf("pinned %v, want %v", st.ServerKey, c.Key)
	}
	bn.stop(h)
	if st := bn.states(); !slices.Equal(st.TLSCA, ca.PEM) || st.NodeID == 0 {
		t.Fatalf("saved state %+v", st)
	}
	h = bn.start(c.URL, "")
	bn.waitRunning(h, 1)
	bn.stop(h)

	plain := newBridgeNode(t, c)
	h = plain.start(c.URL, fmt.Sprintf(`,"auth_key":%q`, c.AuthKey))
	st := plain.waitFor(h, "a TLS refusal", func(st bridgeStatus) bool { return strings.Contains(st.LastError, "certificate") })
	if st.BackendState == localapi.StateRunning {
		t.Fatalf("status %+v", st)
	}
}

// p3p2 follow-up 7 (plan 3 row 30): Prefs.SystemRoots (lochness up
// --tls-ca system) really hands the system roots to the connection: a
// server still on the test CA is then refused (the status shows the
// certificate error), and as the refused Up saves nothing, the stored CA
// stays and a plain Up reconnects with it.
func TestTLSCASystemRootsOverTLS(t *testing.T) {
	ca := tlstest.NewCA(t, "e2e CA")
	c := Start(t, Options{Nodes: 1, TLS: ca})
	n := c.Node(0)
	err := n.backend.Up(context.Background(), nodecore.Prefs{SystemRoots: true})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("Up on the system roots = %v, want a certificate error", err)
	}
	if st, _ := n.states.Load(context.Background()); !slices.Equal(st.TLSCA, ca.PEM) || st.NodeID == 0 {
		t.Fatalf("a refused Up changed the state: %+v", st)
	}
	// What the node shows meanwhile: not running, the certificate error.
	if st := n.Backend().Status(); st.BackendState == localapi.StateRunning || !strings.Contains(st.LastError, "certificate") {
		t.Fatalf("status after the refused Up %+v, want not running with the certificate error", st)
	}
	if err := n.backend.Up(context.Background(), nodecore.Prefs{}); err != nil {
		t.Fatalf("plain Up with the stored CA: %v", err)
	}
}
