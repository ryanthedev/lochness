package pathmon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// host scripts the interface seams.
type host struct {
	mu      sync.Mutex
	ifaces  []net.Interface
	addrs   map[string][]net.Addr
	listErr error
	addrErr error
}

func (h *host) install(t *testing.T) {
	t.Helper()
	sl, sa := listInterfaces, interfaceAddrs
	t.Cleanup(func() { listInterfaces, interfaceAddrs = sl, sa })
	listInterfaces = func() ([]net.Interface, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return slices.Clone(h.ifaces), h.listErr
	}
	interfaceAddrs = func(i *net.Interface) ([]net.Addr, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.addrs[i.Name], h.addrErr
	}
}

func ipnet(s string) net.Addr {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

func phoneHost() *host {
	up := net.FlagUp
	return &host{
		ifaces: []net.Interface{
			{Name: "lo0", Flags: up | net.FlagLoopback},
			{Name: "en0", Flags: up},
			{Name: "pdp_ip0", Flags: up},
			{Name: "utun4", Flags: up},
			{Name: "en1", Flags: 0}, // down
		},
		addrs: map[string][]net.Addr{
			"lo0":     {ipnet("127.0.0.1/8"), ipnet("::1/128"), ipnet("fe80::1/64")},
			"en0":     {ipnet("192.168.1.20/24"), ipnet("fe80::aa/64"), ipnet("2001:db8::20/64"), &net.IPAddr{IP: net.ParseIP("10.9.9.9")}},
			"pdp_ip0": {ipnet("10.20.30.40/32"), ipnet("192.168.1.20/24")}, // a repeat is listed once
			"utun4":   {ipnet("100.64.0.5/32"), ipnet("fd7a:115c:a1e0::5/128")},
			"en1":     {ipnet("172.16.0.1/16")},
		},
	}
}

func pfx(ss ...string) []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range ss {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}

func update(status, iface string) []byte {
	return fmt.Appendf(nil, `{"v":1,"status":%q,"interface":%q,"expensive":false}`, status, iface)
}

func next(t *testing.T, m *Monitor) core.LinkChange {
	t.Helper()
	select {
	case lc := <-m.Changes():
		return lc
	default:
		t.Fatal("no change delivered")
		panic("unreachable")
	}
}

func none(t *testing.T, m *Monitor) {
	t.Helper()
	select {
	case lc := <-m.Changes():
		t.Fatalf("unexpected change %+v", lc)
	default:
	}
}

func TestP4_DW_3_2_AddrsExcludeLinkLocalAndOverlay(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	m.SetOverlay(pfx("100.64.0.0/10", "fd7a:115c:a1e0::/48"))
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	lc := next(t, m)
	want := pfx("10.20.30.40/32", "127.0.0.1/8", "192.168.1.20/24", "::1/128", "2001:db8::20/64")
	if lc.DefaultInterface != "en0" || !slices.Equal(lc.Addrs, want) {
		t.Fatalf("got %+v\nwant Addrs %v", lc, want)
	}
}

func TestWithoutOverlayTheUtunAddressesCount(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	if err := m.Update(update(StatusRequiresConnection, "pdp_ip0")); err != nil {
		t.Fatal(err)
	}
	lc := next(t, m)
	if !slices.Contains(lc.Addrs, netip.MustParsePrefix("100.64.0.5/32")) || lc.DefaultInterface != "pdp_ip0" {
		t.Fatalf("got %+v", lc)
	}
}

func TestP4_DW_3_2_UnsatisfiedHasNoAddrs(t *testing.T) {
	h := phoneHost()
	h.listErr = errors.New("must not be read")
	h.install(t)
	m := New(nil)
	if err := m.Update(update(StatusUnsatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); len(lc.Addrs) != 0 || lc.DefaultInterface != "" {
		t.Fatalf("got %+v, want an empty change", lc)
	}
}

func TestP4_DW_3_2_SatisfiedWithEmptyInterface(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	if err := m.Update(update(StatusSatisfied, "")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); len(lc.Addrs) == 0 || lc.DefaultInterface != "" {
		t.Fatalf("got %+v", lc)
	}
}

func TestP4_DW_3_2_BurstDeliversLast(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	for i := range 100 {
		if err := m.Update(update(StatusSatisfied, fmt.Sprintf("en%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	if lc := next(t, m); lc.DefaultInterface != "en99" {
		t.Fatalf("got %q, want the last update", lc.DefaultInterface)
	}
	none(t, m)
}

// TestP4_DW_3_2_ConcurrentBurstAtMostTwo: a reader draining while two
// Swift queues send a burst gets the last state, and an idle reader at
// most two events (one it was handed mid-burst, then the last).
func TestP4_DW_3_2_ConcurrentBurstAtMostTwo(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	var wg sync.WaitGroup
	for q := range 2 {
		wg.Go(func() {
			for i := range 50 {
				if err := m.Update(update(StatusSatisfied, fmt.Sprintf("q%d-%d", q, i))); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	lc := next(t, m)
	if lc.DefaultInterface != "q0-49" && lc.DefaultInterface != "q1-49" {
		t.Fatalf("got %q, want one queue's last", lc.DefaultInterface)
	}
	none(t, m)

	// One reader takes a value mid-burst: then at most one more is left.
	got := 0
	for i := range 100 {
		if err := m.Update(update(StatusSatisfied, fmt.Sprintf("en%d", i))); err != nil {
			t.Fatal(err)
		}
		if i == 50 {
			<-m.Changes()
			got++
		}
	}
	lc = next(t, m)
	got++
	if got > 2 || lc.DefaultInterface != "en99" {
		t.Fatalf("%d events, last %q", got, lc.DefaultInterface)
	}
}

func TestP4_DW_3_2_MalformedUpdatesDeliverNothing(t *testing.T) {
	phoneHost().install(t)
	m := New(nil)
	for _, bad := range []string{
		`not json`,
		`{"v":1,"status":"satisfied","interface":"en0","expensive":false,"extra":1}`,
		`{"v":2,"status":"satisfied","interface":"en0","expensive":false}`,
		`{"v":1,"status":"maybe","interface":"en0","expensive":false}`,
		`{"v":1,"status":"satisfied"} {}`,
	} {
		if err := m.Update([]byte(bad)); err == nil || !strings.HasPrefix(err.Error(), "pathmon: ") {
			t.Fatalf("Update(%s) = %v", bad, err)
		}
	}
	none(t, m)
}

func TestAddressReadFailures(t *testing.T) {
	h := phoneHost()
	h.install(t)
	m := New(nil)
	h.listErr = errors.New("no ifaces")
	if err := m.Update(update(StatusSatisfied, "en0")); err == nil || !strings.Contains(err.Error(), "listing interfaces: no ifaces") {
		t.Fatalf("Update = %v", err)
	}
	h.listErr, h.addrErr = nil, errors.New("EPERM")
	if err := m.Update(update(StatusSatisfied, "en0")); err == nil || !strings.Contains(err.Error(), "addresses of lo0: EPERM") {
		t.Fatalf("Update = %v", err)
	}
	none(t, m)
}

func TestP4_DW_3_2_PokeRedeliversCurrentState(t *testing.T) {
	h := phoneHost()
	h.install(t)
	log := &logtest.Recorder{}
	m := New(log.Logf)
	if lc, changed, ok := m.Poke(); ok || changed || lc.DefaultInterface != "" || lc.Addrs != nil { // before any update: nothing to re-send
		t.Fatalf("Poke before Update = %+v, %v, %v", lc, changed, ok)
	}
	none(t, m)
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	first := next(t, m)
	lc, changed, ok := m.Poke()
	if !ok || changed || lc.DefaultInterface != "en0" || !slices.Equal(lc.Addrs, first.Addrs) {
		t.Fatalf("Poke on an unchanged network = %+v, changed %v, ok %v; want %+v unchanged", lc, changed, ok, first)
	}
	if again := next(t, m); again.DefaultInterface != "en0" || !slices.Equal(again.Addrs, first.Addrs) {
		t.Fatalf("Poke delivered %+v, want %+v", again, first)
	}
	// Poke re-reads the addresses: a new one after the wake is seen.
	h.mu.Lock()
	h.addrs["en0"] = append(h.addrs["en0"], ipnet("192.168.7.7/24"))
	h.mu.Unlock()
	lc, changed, ok = m.Poke()
	if !ok || !changed || !slices.Contains(lc.Addrs, netip.MustParsePrefix("192.168.7.7/24")) {
		t.Fatalf("Poke after a new address = %+v, changed %v, ok %v", lc, changed, ok)
	}
	if got := next(t, m); !slices.Equal(got.Addrs, lc.Addrs) {
		t.Fatalf("Poke delivered %+v, returned %+v", got, lc)
	}
	// The receiver owns what it got: changing it does not fake a change.
	lc.Addrs[0] = netip.MustParsePrefix("203.0.113.9/32")
	if _, changed, _ = m.Poke(); changed {
		t.Fatal("Poke reported a change after the receiver edited its copy")
	}
	next(t, m)
	h.mu.Lock()
	h.listErr = errors.New("no ifaces")
	h.mu.Unlock()
	if _, changed, ok = m.Poke(); ok || changed {
		t.Fatalf("Poke with a failed read: changed %v, ok %v", changed, ok)
	}
	none(t, m)
	if !log.Has("pathmon: listing interfaces: no ifaces; nothing delivered on wake") {
		t.Fatalf("log %q", log.Lines())
	}
}

func TestPokeComparesWithLastUpdate(t *testing.T) {
	h := phoneHost()
	h.install(t)
	m := New(nil)
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	next(t, m)
	// A new default interface via Update, then a Poke of the same state.
	if err := m.Update(update(StatusSatisfied, "pdp_ip0")); err != nil {
		t.Fatal(err)
	}
	next(t, m)
	if lc, changed, ok := m.Poke(); !ok || changed || lc.DefaultInterface != "pdp_ip0" {
		t.Fatalf("Poke after Update = %+v, changed %v, ok %v", lc, changed, ok)
	}
	next(t, m)
	// Unsatisfied then satisfied again with only a Poke in between: the
	// Poke sees the unsatisfied state as unchanged.
	if err := m.Update(update(StatusUnsatisfied, "")); err != nil {
		t.Fatal(err)
	}
	next(t, m)
	if lc, changed, ok := m.Poke(); !ok || changed || len(lc.Addrs) != 0 {
		t.Fatalf("Poke while unsatisfied = %+v, changed %v, ok %v", lc, changed, ok)
	}
}

func TestPrefixOf(t *testing.T) {
	mapped := &net.IPNet{IP: net.ParseIP("10.1.2.3"), Mask: net.CIDRMask(120, 128)}
	if p, ok := prefixOf(mapped); !ok || p != netip.MustParsePrefix("10.1.2.3/24") {
		t.Fatalf("mapped: %v %v", p, ok)
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(8, 32)}); ok {
		t.Fatal("a 3-byte IP converted")
	}
	if _, ok := prefixOf(&net.IPNet{IP: net.ParseIP("10.0.0.1").To4(), Mask: net.IPMask{0xff, 0x00, 0xff, 0x00}}); ok {
		t.Fatal("a non-canonical mask converted")
	}
}

func TestPokeReplacingUnreadStateReportsNoChange(t *testing.T) {
	h := phoneHost()
	h.install(t)
	m := New(nil)
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	x := next(t, m)                                                      // the core holds X
	if err := m.Update(update(StatusSatisfied, "pdp_ip0")); err != nil { // Y, unread
		t.Fatal(err)
	}
	h.mu.Lock()
	h.ifaces = slices.DeleteFunc(h.ifaces, func(i net.Interface) bool { return i.Name == "pdp_ip0" })
	h.mu.Unlock()
	// The wake re-reads a state that differs from Y; Y was never read, so
	// the core may still hold one equal to it: not "changed", the caller
	// rebinds.
	lc, changed, ok := m.Poke()
	if !ok || changed || lc.DefaultInterface != "pdp_ip0" {
		t.Fatalf("Poke over an unread state = %+v, changed %v, ok %v", lc, changed, ok)
	}
	if got := next(t, m); got.DefaultInterface != "pdp_ip0" || slices.Equal(got.Addrs, x.Addrs) && got.DefaultInterface == x.DefaultInterface {
		t.Fatalf("delivered %+v", got)
	}
	// The returned copy is the caller's own.
	lc.Addrs[0] = netip.MustParsePrefix("203.0.113.9/32")
	m.mu.Lock()
	aliased := m.sent.Addrs[0] == lc.Addrs[0]
	m.mu.Unlock()
	if aliased {
		t.Fatal("Poke's result shares the recorded state")
	}
}

func TestUpdateSeqAndNoOpDedupe(t *testing.T) {
	h := phoneHost()
	h.install(t)
	m := New(nil)
	if m.Seq() != 0 {
		t.Fatalf("initial Seq = %d, want 0", m.Seq())
	}
	// Baseline: delivered, Seq stays 0.
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); lc.Seq != 0 || m.Seq() != 0 {
		t.Fatalf("baseline Seq = %d / %d, want 0", lc.Seq, m.Seq())
	}
	// Identical update (no-op): nothing delivered, Seq stays 0.
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	none(t, m)
	if m.Seq() != 0 {
		t.Fatalf("no-op Seq = %d, want 0", m.Seq())
	}
	// Default interface change: Seq -> 1.
	if err := m.Update(update(StatusSatisfied, "pdp_ip0")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); lc.Seq != 1 || m.Seq() != 1 {
		t.Fatalf("iface change Seq = %d / %d, want 1", lc.Seq, m.Seq())
	}
	// Same interface, but host IP changed: Seq -> 2.
	h.mu.Lock()
	h.addrs["en0"] = []net.Addr{ipnet("192.168.1.99/24")}
	h.mu.Unlock()
	if err := m.Update(update(StatusSatisfied, "pdp_ip0")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); lc.Seq != 2 || m.Seq() != 2 {
		t.Fatalf("ip change Seq = %d / %d, want 2", lc.Seq, m.Seq())
	}
	// Unsatisfied: Seq -> 3.
	if err := m.Update(update(StatusUnsatisfied, "")); err != nil {
		t.Fatal(err)
	}
	if lc := next(t, m); lc.Seq != 3 || m.Seq() != 3 {
		t.Fatalf("unsatisfied Seq = %d / %d, want 3", lc.Seq, m.Seq())
	}
}

// Regression gate: an interface reporting the same IP address under multiple
// prefix lengths (e.g. /64 and /128) in varying orders must always sort and
// compact deterministically, never causing spurious link changes or rebinds.
func TestDeterministicSortWithDuplicateAddrDifferentMasks(t *testing.T) {
	perms := [][]net.Addr{
		{ipnet("2001:db8::1/64"), ipnet("2001:db8::1/128"), ipnet("2001:db8::1/64")},
		{ipnet("2001:db8::1/128"), ipnet("2001:db8::1/64"), ipnet("2001:db8::1/64")},
		{ipnet("2001:db8::1/64"), ipnet("2001:db8::1/64"), ipnet("2001:db8::1/128")},
	}
	h := &host{
		ifaces: []net.Interface{{Name: "en0", Flags: net.FlagUp}},
		addrs:  map[string][]net.Addr{"en0": perms[0]},
	}
	h.install(t)
	m := New(nil)
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	baseline := next(t, m)
	want := pfx("2001:db8::1/64", "2001:db8::1/128")
	if !slices.Equal(baseline.Addrs, want) {
		t.Fatalf("baseline Addrs = %v, want %v", baseline.Addrs, want)
	}
	for i := range 30 {
		h.mu.Lock()
		h.addrs["en0"] = perms[i%len(perms)]
		h.mu.Unlock()
		if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
			t.Fatal(err)
		}
		none(t, m)
		if m.Seq() != 0 {
			t.Fatalf("iter %d: spurious Seq = %d, want 0", i, m.Seq())
		}
		lc, changed, ok := m.Poke()
		if !ok || changed || !slices.Equal(lc.Addrs, want) {
			t.Fatalf("iter %d: Poke() = (%v, changed=%v, ok=%v), want (%v, false, true)", i, lc.Addrs, changed, ok, want)
		}
		_ = next(t, m) // drain Poke delivery
	}
}

// Regression gate: Apple-internal virtual interfaces (Terminus ipsec, AirDrop
// awdl, Continuity llw, CoreDevice anpi) carry ephemeral ULAs that must never
// appear in LinkChange.Addrs or trigger rebinds when they churn.
func TestIgnoresAppleInternalInterfaces(t *testing.T) {
	h := &host{
		ifaces: []net.Interface{
			{Name: "en0", Flags: net.FlagUp},
			{Name: "ipsec0", Flags: net.FlagUp},
			{Name: "awdl0", Flags: net.FlagUp},
			{Name: "llw0", Flags: net.FlagUp},
			{Name: "anpi0", Flags: net.FlagUp},
		},
		addrs: map[string][]net.Addr{
			"en0":    {ipnet("192.168.1.73/24")},
			"ipsec0": {ipnet("fd74:6572:6d6e:7573:c:3193:f110:d53/64"), ipnet("fd74:6572:6d6e:7573:c:3193:f110:d53/128")},
			"awdl0":  {ipnet("fd56:9f46:389a::1/64")},
			"llw0":   {ipnet("fd30:95bf:208d::1/64")},
			"anpi0":  {ipnet("fd12:3456:789a::1/64")},
		},
	}
	h.install(t)
	m := New(nil)
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	lc := next(t, m)
	want := pfx("192.168.1.73/24")
	if !slices.Equal(lc.Addrs, want) {
		t.Fatalf("Addrs = %v, want %v", lc.Addrs, want)
	}
	// Mutating Apple-internal interfaces must not produce a link change.
	h.mu.Lock()
	h.addrs["ipsec0"] = []net.Addr{ipnet("fd74:6572:6d6e:7573:d:3193:f110:d53/128")}
	h.addrs["anpi0"] = []net.Addr{ipnet("fd99:8877:6655::1/64")}
	h.mu.Unlock()
	if err := m.Update(update(StatusSatisfied, "en0")); err != nil {
		t.Fatal(err)
	}
	none(t, m)
	if m.Seq() != 0 {
		t.Fatalf("Seq = %d after Apple-internal interface churn, want 0", m.Seq())
	}
}
