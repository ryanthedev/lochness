package cli

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// DW-6.4 (cli): lochness up --advertise-routes with a refused prefix
// fails with a usage error before anything reaches the daemon (so the
// server never sees it); good routes, --accept-routes and
// --snat-subnet-routes go out only when given.
func TestP3_DW_6_4_UpAdvertiseRoutes(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	for arg, want := range map[string]string{
		"0.0.0.0/0":               "--advertise-exit-node",
		"::/0":                    "--advertise-exit-node",
		"0.0.0.0/1":               "this network",
		"10.0.1.0/24,127.0.0.0/8": "loopback",
		"fe80::/10":               "link-local",
		"::ffff:10.0.0.0/104":     "IPv4-mapped",
		"10.0.1.5/24":             "not a network address",
		"10.0.1.0/33":             "--advertise-routes:",
		strings.Repeat("10.0.1.0/24,", wire.MaxAdvertiseRoutes) + "10.0.2.0/24": "at most 64 allowed",
	} {
		code, out, errOut := run(f, "up", "--advertise-routes", arg)
		if code != 2 || out != "" || !strings.Contains(errOut, want) || !strings.Contains(errOut, "usage: lochness up") {
			t.Errorf("--advertise-routes %.40s: %d %q %q", arg, code, out, errOut)
		}
	}
	if f.reached {
		t.Fatal("a refused route reached the daemon")
	}
	if code, _, errOut := run(f, "up", "--advertise-routes", "10.0.1.0/24, fd12:3456::/64", "--accept-routes", "--snat-subnet-routes=false"); code != 0 {
		t.Fatalf("%d %q", code, errOut)
	}
	if r := f.req; !slices.Equal(r.AdvertiseRoutes, []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("fd12:3456::/64")}) ||
		r.AcceptRoutes == nil || !*r.AcceptRoutes || r.SNATSubnetRoutes == nil || *r.SNATSubnetRoutes {
		t.Fatalf("request %+v", r)
	}
	if run(f, "up"); f.req.AdvertiseRoutes != nil || f.req.AcceptRoutes != nil || f.req.SNATSubnetRoutes != nil {
		t.Fatalf("an up without route flags sent choices: %+v", f.req)
	}
	if run(f, "up", "--advertise-routes", ""); f.req.AdvertiseRoutes == nil || len(f.req.AdvertiseRoutes) != 0 {
		t.Fatalf(`--advertise-routes "" sent %#v, want an empty list`, f.req.AdvertiseRoutes)
	}
}

// lochness status shows the routes this node serves and those its peers
// serve.
func TestStatusShowsRoutes(t *testing.T) {
	st := running
	st.Self.PrimaryRoutes = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	st.Peers = slices.Clone(st.Peers)
	st.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("10.0.2.0/24")}
	f := &fakeClient{status: st}
	code, out, errOut := run(f, "status")
	if code != 0 || !strings.Contains(out, "serving:  192.168.0.0/16\n") || !strings.Contains(out, "routes:   lan2  10.0.1.0/24,10.0.2.0/24\n") {
		t.Fatalf("%d %q\n%s", code, errOut, out)
	}
}

// Fix round, minor: routes whose forwarding failed are not on the
// serving: line (which would contradict the warning) but on their own
// not serving: line; peer: lines keep their columns' order.
func TestP3P6F_119_StatusSeparatesUnservedRoutes(t *testing.T) {
	st := running
	st.Self.PrimaryRoutes = []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24"), netip.MustParsePrefix("192.168.0.0/16")}
	st.NotServing = []netip.Prefix{netip.MustParsePrefix("10.0.1.0/24")}
	st.Warnings = []string{"the subnet routes [10.0.1.0/24] are not served"}
	code, out, _ := run(&fakeClient{status: st}, "status")
	for _, w := range []string{"\nserving:      192.168.0.0/16\n", "\nnot serving:  10.0.1.0/24 (see the warning)\n", "\npeer:         lan2 ", "\nwarning:      the subnet routes [10.0.1.0/24] are not served\n"} {
		if code != 0 || !strings.Contains(out, w) {
			t.Fatalf("%d: %q lacks %q", code, out, w)
		}
	}
	st.Self.PrimaryRoutes = st.NotServing // all of them failed: no serving: line
	if _, out, _ := run(&fakeClient{status: st}, "status"); strings.Contains(out, "\nserving:") {
		t.Fatalf("%q", out)
	}
}

// DW-7.5/7.7 (cli): --advertise-exit-node, --exit-node and
// --exit-node-allow-lan go out only when given (--exit-node "" = none);
// --advertise-exit-node with --exit-node is a usage error before the
// daemon; the daemon's ErrExitNodeConflict kind is one too.
func TestP3_DW_7_7_UpExitFlags(t *testing.T) {
	f := &fakeClient{upResp: localapi.UpResponse{Status: running}}
	if code, _, errOut := run(f, "up", "--advertise-exit-node", "--exit-node", "gw"); code != 2 || !strings.Contains(errOut, "--advertise-exit-node and --exit-node together") || f.reached {
		t.Fatalf("%d %q, reached %v", code, errOut, f.reached)
	}
	if code, _, errOut := run(f, "up", "--exit-node", "gw", "--exit-node-allow-lan"); code != 0 || *f.req.ExitNode != "gw" || !*f.req.ExitNodeAllowLAN || f.req.AdvertiseExitNode != nil {
		t.Fatalf("%d %q %+v", code, errOut, f.req)
	}
	if run(f, "up", "--exit-node", "", "--advertise-exit-node"); *f.req.ExitNode != "" || !*f.req.AdvertiseExitNode {
		t.Fatalf("%+v", f.req)
	}
	if run(f, "up"); f.req.ExitNode != nil || f.req.ExitNodeAllowLAN != nil || f.req.AdvertiseExitNode != nil {
		t.Fatalf("an up without exit flags sent choices: %+v", f.req)
	}
}

// TestBL_82_StatusShowsFilterCounters: lochness status prints the
// packet filter's counters, the drops by reason, on one filter: line;
// a filter that is not enforcing says so; a status without them (an
// older daemon) prints no filter: line; --json carries them as is.
func TestBL_82_StatusShowsFilterCounters(t *testing.T) {
	st := running
	st.Filter = &localapi.FilterStats{Enforcing: true, Allowed: 120, Dropped: 6, DroppedDenied: 3, DroppedMalformed: 2, DroppedFragment: 1, Flows: 4, MaxFlows: 4096, FlowEvictions: 9}
	want := "\nfilter:  allowed 120, dropped 6 (denied 3, malformed 2, fragment 1), flows 4 of 4096 (9 evicted)\n"
	if code, out, _ := run(&fakeClient{status: st}, "status"); code != 0 || !strings.Contains(out, want) {
		t.Fatalf("%d: %q lacks %q", code, out, want)
	}
	if _, out, _ := run(&fakeClient{status: st}, "status", "--json"); !strings.Contains(out, `"dropped_denied": 3`) || !strings.Contains(out, `"allowed": 120`) {
		t.Fatalf("json: %s", out)
	}
	st.Filter = &localapi.FilterStats{MaxFlows: 4096}
	if _, out, _ := run(&fakeClient{status: st}, "status"); !strings.Contains(out, "\nfilter:  not enforcing (every inbound packet passes)\n") {
		t.Fatalf("%q", out)
	}
	st.Filter = nil
	if _, out, _ := run(&fakeClient{status: st}, "status"); strings.Contains(out, "filter:") {
		t.Fatalf("an older daemon's status: %q", out)
	}
}
