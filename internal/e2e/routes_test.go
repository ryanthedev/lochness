package e2e

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	nodecore "github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// peerRoutes is the routes n's status shows peer p serving.
func peerRoutes(n, p *Node) []netip.Prefix {
	for _, ps := range n.Backend().Status().Peers {
		if ps.NodeKey == p.NodeKey() {
			return ps.Routes
		}
	}
	return nil
}

func waitRoutes(t *testing.T, n, p *Node, limit time.Duration, what string, want ...netip.Prefix) {
	t.Helper()
	poll.Until(t, limit, what, func() bool { return slices.Equal(peerRoutes(n, p), want) },
		func() string { return fmt.Sprintf("routes %v, want %v", peerRoutes(n, p), want) })
}

// DW-6.2 (e2e): R advertises 10.0.1.0/24 and the overlay range; once
// its netmap names the overlay R stops sending the overlay range (the
// server refuses it too, listed as refused: core tests), it cannot be
// approved, and R stays on the tailnet. Approved by `lochness-server routes approve` in
// another process, A (--accept-routes) gets the route; revoked the same
// way, it is gone from A within the generation poll plus 5 s. R's route
// choices survive its restart (they are stored).
func TestP3_DW_6_2_RouteApproveRevoke(t *testing.T) {
	c := Start(t, Options{Nodes: 2})
	r, a := c.Node(0), c.Node(1)
	lan, overlay := netip.MustParsePrefix("10.0.1.0/24"), core.DefaultIPv4Pool
	accept := true
	check(t, a.Backend().Up(context.Background(), nodecore.Prefs{AcceptRoutes: &accept}))
	check(t, r.Backend().Up(context.Background(), nodecore.Prefs{AdvertiseRoutes: []netip.Prefix{lan, overlay}}))
	rid := r.Backend().Status().Self.ID
	poll.Until(t, 5*time.Second, "R's routes to reach the server without the overlay range", func() bool {
		rs, err := c.Server().ListRoutes(context.Background())
		return err == nil && len(rs) == 1 && slices.Equal(rs[0].Routes, []core.RouteState{{Prefix: lan, Advertised: true}})
	}, func() string {
		rs, err := c.Server().ListRoutes(context.Background())
		return fmt.Sprintf("%+v %v", rs, err)
	})
	if err := c.RoutesCLI(true, rid, overlay); err == nil {
		t.Fatal("the overlay range was approved")
	}
	if got := r.Backend().Status().BackendState; got != localapi.StateRunning {
		t.Fatalf("R is %s after advertising the overlay range", got)
	}

	start := time.Now()
	check(t, c.RoutesCLI(true, rid, lan))
	waitRoutes(t, a, r, core.GenerationPollInterval+5*time.Second, "the approved route at A", lan)
	t.Logf("an approval in another process reached A in %v", time.Since(start))
	if got := r.Backend().Status().Self.PrimaryRoutes; !slices.Equal(got, []netip.Prefix{lan}) {
		t.Fatalf("R serves %v", got)
	}

	start = time.Now()
	check(t, c.RoutesCLI(false, rid, lan))
	waitRoutes(t, a, r, core.GenerationPollInterval+5*time.Second, "the revoked route gone from A")
	t.Logf("a revocation in another process reached A in %v", time.Since(start))

	// Approved again; R restarts with no route flags (lochnessd's restart
	// path) and keeps advertising.
	check(t, c.RoutesCLI(true, rid, lan))
	waitRoutes(t, a, r, core.GenerationPollInterval+5*time.Second, "the route approved again", lan)
	r = c.Restart(0)
	check(t, r.Backend().Up(context.Background(), nodecore.Prefs{}))
	// A held the route all along; the restarted R itself must be served it
	// again, which needs its stored choice in its map requests.
	poll.Until(t, 5*time.Second, "the restarted R to serve the route", func() bool {
		return slices.Equal(r.Backend().Status().Self.PrimaryRoutes, []netip.Prefix{lan})
	}, func() string { return fmt.Sprintf("R serves %v", r.Backend().Status().Self.PrimaryRoutes) })
	waitRoutes(t, a, r, 5*time.Second, "the route at A after R's restart", lan)
}
