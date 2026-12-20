package e2e

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
)

// hookCount is a recording socket Control function: it counts the
// sockets made through it.
type hookCount struct{ n atomic.Int64 }

func (h *hookCount) control(string, string, syscall.RawConn) error { h.n.Add(1); return nil }

// DW-7.3 (recording hook): the peer UDP sockets, the DERP connections and
// the control connection are made through the hook cmd/lochnessd gives
// the bypass; after a link change whose addresses no longer hold the
// node's (loopback) ones, the UDP sockets Paths.Rebind swaps in, the DERP
// redials it starts and the restarted control stream are made through it
// again.
func TestP3_DW_7_3_RebindSocketsCarryTheHook(t *testing.T) {
	var udp, derp, ctl hookCount
	c := Start(t, Options{Nodes: 2, Links: true, Bypass: func(i int) *SocketHooks {
		if i != 1 {
			return nil
		}
		return &SocketHooks{UDP: udp.control, DERP: derp.control, Control: ctl.control}
	}})
	n := c.Node(1)
	waitPeers(t, c, 1, 10*time.Second)
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}
	n.LinkChange(nodecore.LinkChange{DefaultInterface: "en0", Addrs: loop}) // the baseline
	counts := func() string {
		return fmt.Sprintf("udp %d, derp %d, control %d", udp.n.Load(), derp.n.Load(), ctl.n.Load())
	}
	poll.Until(t, 10*time.Second, "the node's first sockets through the hook", func() bool {
		return udp.n.Load() > 0 && derp.n.Load() > 0 && ctl.n.Load() > 0
	}, counts)
	// With no change the counts stay put (measured: udp 2, derp 1,
	// control 4 over 6 s), so a rise below is the change's doing.
	// The backend took the baseline (a second state sent before would
	// replace it, and become the baseline itself).
	poll.Until(t, 5*time.Second, "the baseline read", func() bool { return len(n.links) == 0 }, counts)
	u, d, k := udp.n.Load(), derp.n.Load(), ctl.n.Load()
	n.LinkChange(nodecore.LinkChange{DefaultInterface: "en1", Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.7/24")}})
	poll.Until(t, 15*time.Second, "new UDP sockets, a DERP redial and a control stream restart through the hook", func() bool {
		return udp.n.Load() > u && derp.n.Load() > d && ctl.n.Load() > k
	}, counts)
}
