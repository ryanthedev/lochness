package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
)

// routeAdmin is the subnet route part of admin.
type routeAdmin interface {
	ListRoutes(ctx context.Context) ([]wire.AdminNodeRoutes, error)
	ApproveRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error
	RevokeRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error
}

func (l localAdmin) ListRoutes(ctx context.Context) ([]wire.AdminNodeRoutes, error) {
	ns, err := l.s.ListRoutes(ctx)
	out := make([]wire.AdminNodeRoutes, len(ns))
	for i, n := range ns {
		out[i] = wire.AdminNodeRoutes{ID: n.ID, Name: n.Name, Expired: n.Expired, Routes: make([]wire.AdminRoute, len(n.Routes))}
		for j, rt := range n.Routes {
			out[i].Routes[j] = wire.AdminRoute{Prefix: rt.Prefix, Advertised: rt.Advertised, Approved: rt.Approved, Primary: rt.Primary, Refused: rt.Refused}
		}
	}
	return out, err
}

func (l localAdmin) ApproveRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return l.s.ApproveRoutes(ctx, id, routes)
}

func (l localAdmin) RevokeRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return l.s.RevokeRoutes(ctx, id, routes)
}

func (a *httpAdmin) ListRoutes(ctx context.Context) (rs []wire.AdminNodeRoutes, err error) {
	err = a.call(ctx, "GET", wire.AdminPathRoutes, nil, http.StatusOK, &rs)
	return rs, err
}

func (a *httpAdmin) ApproveRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return a.call(ctx, "POST", nodePath(id, "/routes/approve"), wire.AdminRoutes{Routes: routes}, http.StatusNoContent, nil)
}

func (a *httpAdmin) RevokeRoutes(ctx context.Context, id uint64, routes []netip.Prefix) error {
	return a.call(ctx, "POST", nodePath(id, "/routes/revoke"), wire.AdminRoutes{Routes: routes}, http.StatusNoContent, nil)
}

// routeState is a route's STATE cell: refused (with why), else primary
// (served), approved at an expired node (served by no one through it),
// approved with another node primary, advertised, or approved but no
// longer advertised.
func routeState(rt wire.AdminRoute, expired bool) string {
	switch {
	case rt.Refused != "":
		return "refused: " + rt.Refused
	case rt.Primary:
		return "primary"
	case rt.Approved && expired:
		return "approved, node key expired (not served)"
	case rt.Approved && rt.Advertised:
		return "approved (another node is primary)"
	case rt.Approved:
		return "approved, not advertised"
	}
	return "advertised, not approved"
}

func (r *runner) listRoutes(o *opts) error {
	return r.withAdmin(o, func(a admin) error {
		ctx, cancel := adminCtx()
		defer cancel()
		ns, err := a.ListRoutes(ctx)
		if err != nil {
			return err
		}
		var w bytes.Buffer
		fmt.Fprintln(&w, "ID\tNAME\tROUTE\tSTATE")
		for _, n := range ns {
			for _, rt := range n.Routes {
				fmt.Fprintf(&w, "%d\t%s\t%s\t%s\n", n.ID, n.Name, rt.Prefix, routeState(rt, n.Expired))
			}
		}
		return cliflag.WriteTable(r.stdout, w.Bytes())
	})
}

// parseRoutes reads a ROUTES argument: comma-separated prefixes.
func parseRoutes(arg string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for s := range strings.SplitSeq(arg, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, cliflag.UsageError{Msg: fmt.Sprintf("ROUTES %q: %v", arg, err)}
		}
		out = append(out, p)
	}
	return out, nil
}

func (r *runner) approveRoutes(o *opts) error {
	routes, err := parseRoutes(o.args[1])
	if err != nil {
		return err
	}
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.ApproveRoutes(ctx, id, routes) }, "approved the routes of", "updated")
}

func (r *runner) revokeRoutes(o *opts) error {
	routes, err := parseRoutes(o.args[1])
	if err != nil {
		return err
	}
	return r.nodeCmd(o, func(ctx context.Context, a admin, id uint64) error { return a.RevokeRoutes(ctx, id, routes) }, "revoked the routes of", "updated")
}
