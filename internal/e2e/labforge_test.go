package e2e

// The lab's hostile linked peer (plan 7 final review 1), skipped unless
// LOCHNESS_LAB_FORGE is set: lab/scenarios/link-dns.sh runs it from the
// e2e test binary in the internet namespace. It plays server B's admin
// with a modified node: it registers a node with B under a disco key it
// holds (B's admin tags it, so B exports it to A), keeps its map stream
// open (online), and waits until its netmap lists the target (a node of
// A, LAB_FORGE_TARGET). Then, for each round the scenario starts (by
// creating LAB_FORGE_DIR/round<N>), it sends the target, through a raw
// link relay connection to A holding B's server key, a sealed
// CallMeMaybe naming LAB_FORGE_ATTACKER every 500 ms for LAB_FORGE_SECS
// (or until a probe came), listening on that address meanwhile, and
// prints "forge: round N sent S probes P": the UDP datagrams the target
// sent the attacker. Each round also sends one frame from a node A does
// not import, which A refuses and counts: that starts A's next stats
// line, which then shows the disco A's relay dropped (derp.LinkDisco, an
// activity counter that never starts a line on its own). Environment:
//
//	LAB_FORGE_URL             B's URL (control and link channel)
//	LAB_FORGE_SERVER_KEY_FILE B's server.key
//	LAB_FORGE_AUTHKEY_FILE    a pre-auth key of B
//	LAB_FORGE_PEER_URL        A's URL
//	LAB_FORGE_PEER_KEY        A's server key
//	LAB_FORGE_TARGET          the target's name in B's netmaps (lan1.a)
//	LAB_FORGE_ATTACKER        the address the CallMeMaybe names (ip:port)
//	LAB_FORGE_DIR             where the round files appear
//	LAB_FORGE_ROUNDS          rounds before it exits
//	LAB_FORGE_SECS            the longest a round forges

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/adapters/control"
	"github.com/ryanthedev/lochness/internal/platform/keyfile"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

func TestLabForgeCallMeMaybe(t *testing.T) {
	if os.Getenv("LOCHNESS_LAB_FORGE") == "" {
		t.Skip("lab only: set LOCHNESS_LAB_FORGE (lab/scenarios/link-dns.sh)")
	}
	env := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("%s is not set", name)
		}
		return v
	}
	srv, err := keyfile.LoadOrCreateMachine(env("LAB_FORGE_SERVER_KEY_FILE"))
	check(t, err)
	var peerKey keys.MachinePublic
	check(t, peerKey.UnmarshalText([]byte(env("LAB_FORGE_PEER_KEY"))))
	auth, err := os.ReadFile(env("LAB_FORGE_AUTHKEY_FILE"))
	check(t, err)
	attacker := netip.MustParseAddrPort(env("LAB_FORGE_ATTACKER"))
	rounds, err := strconv.Atoi(env("LAB_FORGE_ROUNDS"))
	check(t, err)
	secs, err := strconv.Atoi(env("LAB_FORGE_SECS"))
	check(t, err)
	target, dir := env("LAB_FORGE_TARGET"), env("LAB_FORGE_DIR")

	// The hostile node: registered with B, online through its stream.
	nk, dk := key.NewNode(), key.NewDisco()
	conn := control.New(control.Options{Machine: key.NewMachine(), Logf: t.Logf})
	cl := conn.Client(env("LAB_FORGE_URL"), tskey.FromMachine(srv.Public()))
	r, err := cl.Register(t.Context(), wire.RegisterRequest{NodeKey: tskey.FromNode(nk.Public()), DiscoKey: tskey.FromDisco(dk.Public()),
		AuthKey: strings.TrimSpace(string(auth)), Hostname: "forger"})
	if err != nil || !r.Authorized {
		t.Fatalf("register: %+v %v", r, err)
	}
	fmt.Printf("forge: registered as node %d\n", r.NodeID)
	var mu sync.Mutex
	var tgt *wire.Node
	found := make(chan struct{})
	go cl.Map(t.Context(), wire.MapRequest{NodeKey: tskey.FromNode(nk.Public()), DiscoKey: tskey.FromDisco(dk.Public()), Stream: true}, // drop: it ends with the test
		func(m *wire.MapResponse) error {
			mu.Lock()
			defer mu.Unlock()
			for _, p := range m.Peers {
				if p.Name == target && tgt == nil {
					tgt = &p
					close(found)
				}
			}
			return nil
		})
	select {
	case <-found:
	case <-time.After(2 * time.Minute):
		t.Fatalf("no %s in the forger's netmap", target)
	}
	fmt.Printf("forge: target %s found\n", target)

	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(attacker))
	check(t, err)
	defer udp.Close()
	var probes atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := udp.ReadFromUDPAddrPort(buf); err != nil {
				return
			}
			probes.Add(1)
		}
	}()
	frame, err := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: tskey.FromNode(nk.Public()), Dst: tgt.NodeKey,
		Payload: forgedCallMeMaybe(dk, tskey.ToDisco(tgt.DiscoKey), attacker)})
	check(t, err)
	for round := 1; round <= rounds; round++ {
		for {
			if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("round%d", round))); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		// A relay connection per round: A ends a silent one after its idle
		// timeout (75 s), and this one sends no keepalives.
		nc := dialLinkRelay(t, srv, peerKey, env("LAB_FORGE_PEER_URL"))
		// A frame from no node A imports: A counts it (a refusal), which
		// makes A's next stats line print, with the disco it dropped.
		marker, err := wire.AppendLinkRelayFrame(nil, wire.LinkRelayFrame{Src: tskey.FromNode(key.NewNode().Public()), Dst: tgt.NodeKey, Payload: []byte("marker")})
		check(t, err)
		_, err = nc.Write(marker)
		check(t, err)
		before, sent := probes.Load(), 0
		for end := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(end) && probes.Load() == before; sent++ {
			_, err := nc.Write(frame)
			check(t, err)
			time.Sleep(500 * time.Millisecond)
		}
		time.Sleep(2 * time.Second) // a probe already on its way
		fmt.Printf("forge: round %d sent %d probes %d\n", round, sent, probes.Load()-before)
	}
}
