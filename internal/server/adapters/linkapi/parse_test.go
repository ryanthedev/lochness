package linkapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// rawFrame is body as one frame of exactly wire.MaxLinkFrame bytes: body
// is prefix, copies of elem, then suffix.
func rawFrame(prefix, elem, suffix string) []byte {
	n := (wire.MaxLinkFrame - len(prefix) - len(suffix) + 1) / (len(elem) + 1)
	body := prefix + strings.Repeat(elem+",", n-1) + elem + suffix
	body += strings.Repeat(" ", wire.MaxLinkFrame-len(body)) // white space up to the cap
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// totalAlloc is the bytes allocated so far.
func totalAlloc() uint64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.TotalAlloc
}

// A linked peer's frame of wire.MaxLinkFrame bytes costs the dialer at
// most a small multiple of its size, however it is shaped (plan 7 Phase 3
// reviews: a 1 MiB frame of empty objects under a known array, the key
// given again after it, decoded about 350 thousand nodes, 280 MB, and
// was still valid, so a peer could send them at the frame rate). Each
// shape here ends the feed as malformed at the first such frame; the
// peer sends ten.
func TestP7_3_HostileFrameCost(t *testing.T) {
	for name, f := range map[string][]byte{
		"dup key keepalive": rawFrame(`{"v":2,"epoch":7,"seq":4,"chunk":{"nodes":[`, `{}`, `]},"chunk":null,"keep_alive":true}`),
		"dup key chunk":     rawFrame(`{"v":2,"epoch":7,"seq":4,"begin":null,"begin":{"count":0},"x":[`, `{}`, `]}`),
		"chunk of empties":  rawFrame(`{"v":2,"epoch":7,"seq":4,"chunk":{"nodes":[`, `{}`, `]}}`),
		"upsert endpoints":  rawFrame(`{"v":2,"epoch":7,"seq":4,"upsert":{"rid":1,"endpoints":[`, `"1.2.3.4:5"`, `]}}`),
	} {
		t.Run(name, func(t *testing.T) {
			k := key.NewMachine()
			srv := fakePeer(t, k, func(w *fw) {
				w.snapshot(fakeNode(1)) // seq 1 to 3
				for range 10 {
					if _, err := w.nc.Write(f); err != nil {
						return
					}
				}
			})
			a := newSide(t, 1)
			l := linkFake(t, a, k, srv.URL)
			runtime.GC()
			before := totalAlloc()
			_, err := a.link.feed(t.Context(), l)
			used := totalAlloc() - before
			t.Logf("%s: %v; %d bytes allocated in the process", name, err, used)
			if !errors.Is(err, wire.ErrMalformed) {
				t.Errorf("feed: %v, want malformed", err)
			}
			// Both ends run here: the fake peer's Noise writes count too.
			if used > 8*wire.MaxLinkFrame {
				t.Errorf("%d bytes allocated for ten frames of %d", used, wire.MaxLinkFrame)
			}
		})
	}
}

// padded is a keepalive of seq padded with an unknown field (ignored, so
// valid) to exactly wire.MaxLinkFrame bytes, as a frame.
func padded(seq int) []byte {
	head := fmt.Sprintf(`{"v":2,"epoch":7,"seq":%d,"keep_alive":true,"pad":"`, seq)
	body := head + strings.Repeat("a", wire.MaxLinkFrame-len(head)-2) + `"}`
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

// fullNode is node i of a snapshot with every field at its limit.
func fullNode(i int) wire.LinkNode {
	n := fakeNode(i)
	n.NodeKey, n.DiscoKey = storetest.NodeKey(1000+i), storetest.DiscoKey(1000+i)
	n.Addr = netip.AddrFrom16([16]byte{0xfd, 0x55, 0, 1, 0, 2, 14: byte(i >> 8), 15: byte(i)})
	n.Name = fmt.Sprintf("%063d", i)
	n.Endpoints = make([]netip.AddrPort, wire.MaxLinkEndpoints)
	for j := range n.Endpoints {
		n.Endpoints[j] = netip.MustParseAddrPort(fmt.Sprintf("[2001:db8:ffff:ffff:ffff:ffff:ffff:%x]:65535", 0xf000+j))
	}
	return n
}

// Every frame is charged to the byte bucket from its length, before its
// body is read: a peer padding keepalives (valid: unknown fields are
// ignored) to the frame cap has its feed closed (errFlood) after
// byteBurst bytes, long before the frame bucket would. An honest peer at
// its worst, snapBurst snapshots of wire.MaxLinkNodes nodes with every
// field at its limit at once, is not.
func TestP7_3_FeedByteBudget(t *testing.T) {
	t.Run("padded keepalives", func(t *testing.T) {
		k := key.NewMachine()
		frames := make([][]byte, frameBurst/2) // the frame bucket alone lets them all through
		for i := range frames {
			frames[i] = padded(4 + i)
		}
		srv := fakePeer(t, k, func(w *fw) {
			w.snapshot(fakeNode(1))
			for _, f := range frames {
				if _, err := w.nc.Write(f); err != nil {
					return
				}
			}
		})
		a := newSide(t, 1)
		got, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
		if !got || !errors.Is(err, errFlood) || a.link.Counters()["flooded"] != 1 {
			t.Fatalf("feed: %v %v, counters %v", got, err, a.link.Counters())
		}
	})
	t.Run("honest worst", func(t *testing.T) {
		k := key.NewMachine()
		nodes := make([]wire.LinkNode, wire.MaxLinkNodes)
		for i := range nodes {
			nodes[i] = fullNode(i + 1)
			nodes[i].RID = uint64(i + 1)
		}
		srv := fakePeer(t, k, func(w *fw) {
			for range snapBurst {
				w.send(wire.LinkMsg{Begin: &wire.LinkBegin{Count: len(nodes)}})
				for i := 0; i < len(nodes); i += wire.MaxLinkChunk {
					w.send(wire.LinkMsg{Chunk: &wire.LinkChunk{Nodes: nodes[i : i+wire.MaxLinkChunk]}})
				}
				w.send(wire.LinkMsg{End: true})
			}
			w.keepAlive()
		})
		a := newSideDeps(t, 1, func(d *core.Deps) { d.LinkMaxImports, d.LinkMaxPeers = wire.MaxLinkNodes, wire.MaxLinkNodes })
		start := time.Now()
		got, err := a.link.feed(t.Context(), linkFake(t, a, k, srv.URL))
		if !got || errors.Is(err, errFlood) || !strings.Contains(err.Error(), "EOF") {
			t.Fatalf("feed: %v %v, counters %v", got, err, a.link.Counters())
		}
		if n := len(a.svc.Imported("f")); n != wire.MaxLinkNodes {
			t.Fatalf("%d imported", n)
		}
		t.Logf("%d snapshots of %d full nodes in %v", snapBurst, wire.MaxLinkNodes, time.Since(start))
	})
}
