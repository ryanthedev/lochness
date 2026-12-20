package pathmon

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// The OS reads; tests replace them.
var (
	listInterfaces = net.Interfaces
	interfaceAddrs = (*net.Interface).Addrs
)

// Path statuses, as NWPath.Status names them.
const (
	StatusSatisfied          = "satisfied"
	StatusUnsatisfied        = "unsatisfied"
	StatusRequiresConnection = "requiresConnection"
)

// path is the JSON Update takes.
type path struct {
	V         int    `json:"v"`
	Status    string `json:"status"`
	Interface string `json:"interface"`
	Expensive bool   `json:"expensive"`
}

// Monitor implements core.LinkMonitor from the path updates Swift sends.
// It is safe for concurrent use.
type Monitor struct {
	logf lf.Func
	ch   chan core.LinkChange

	mu      sync.Mutex
	last    *path           // nil until the first Update
	sent    core.LinkChange // the last state delivered
	seq     uint64          // monotonic count of post-baseline link changes delivered
	overlay []netip.Prefix
}

var _ core.LinkMonitor = (*Monitor)(nil)

// New returns a Monitor with nothing delivered until the first Update.
func New(logf lf.Func) *Monitor {
	return &Monitor{logf: lf.Or(logf), ch: make(chan core.LinkChange, 1)}
}

// Changes implements core.LinkMonitor: the newest state (an unread older
// one is replaced).
func (m *Monitor) Changes() <-chan core.LinkChange { return m.ch }

// SetOverlay names the tailnet's prefixes and the node's own addresses;
// addresses inside them (the utun's) are left out of later changes.
func (m *Monitor) SetOverlay(prefixes []netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.overlay = slices.Clone(prefixes)
}

// Update parses one path update, {"v":1,"status":...,"interface":...,
// "expensive":...}, reads the interface addresses and delivers the
// state. A path that is not satisfied ("unsatisfied") has no addresses
// and no default interface; "requiresConnection" counts as satisfied, as
// wireguard-apple's isSatisfiable does. A malformed update, or a failed
// address read, returns an error and delivers nothing.
func (m *Monitor) Update(pathJSON []byte) error {
	var p path
	if err := strictjson.Decode(pathJSON, &p); err != nil {
		return fmt.Errorf("pathmon: path update is not a path JSON object: %w", err)
	}
	switch {
	case p.V != 1:
		return fmt.Errorf("pathmon: path update version %d, want 1", p.V)
	case p.Status != StatusSatisfied && p.Status != StatusUnsatisfied && p.Status != StatusRequiresConnection:
		return fmt.Errorf("pathmon: unknown path status %q", p.Status)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	lc, err := m.stateLocked(&p)
	if err != nil {
		return err
	}
	baseline := m.last == nil
	changed := !baseline && (lc.DefaultInterface != m.sent.DefaultInterface || !slices.Equal(lc.Addrs, m.sent.Addrs))
	m.last = &p
	if baseline {
		m.sendLocked(lc)
	} else if changed {
		m.seq++
		lc.Seq = m.seq
		m.sendLocked(lc)
	}
	return nil
}

// Seq returns the monotonic count of post-baseline link changes delivered.
func (m *Monitor) Seq() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq
}

// Poke re-reads the addresses for the last path and delivers the state
// again (after a wake). It returns that state (the caller's own copy)
// and changed: the state differs (default interface or addresses) from
// the last one delivered and the receiver has taken that one, so the
// core will see a change. ok is false when nothing was delivered: before
// the first Update, or when the read failed (logged). The core rebinds
// only when a state differs from the last one it saw
// (Backend.linkChanged), so the caller rebinds itself when ok and not
// changed, and a changed state reaches Rebind through the core: one
// Rebind per wake, or two when Poke replaced an unread state, never
// none, as long as SetOverlay keeps the same overlay as the core's (a
// difference only in addresses the core filters rebinds neither way).
func (m *Monitor) Poke() (lc core.LinkChange, changed, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		return core.LinkChange{}, false, false
	}
	lc, err := m.stateLocked(m.last)
	if err != nil {
		m.logf("%v; nothing delivered on wake", err)
		return core.LinkChange{}, false, false
	}
	changed = lc.DefaultInterface != m.sent.DefaultInterface || !slices.Equal(lc.Addrs, m.sent.Addrs)
	if changed {
		m.seq++
	}
	lc.Seq = m.seq
	if m.sendLocked(lc) { // the core never saw the replaced state: what it holds is unknown
		changed = false
	}
	lc.Addrs = slices.Clone(lc.Addrs) // the receiver owns the delivered one
	return lc, changed, true
}

// sendLocked replaces an unread state with lc, records it as sent and
// reports whether an unread state was replaced. m.mu must be held: it
// makes the drain and the send one step for every sender.
func (m *Monitor) sendLocked(lc core.LinkChange) (replaced bool) {
	select {
	case <-m.ch:
		replaced = true
	default:
	}
	m.ch <- lc
	m.sent = core.LinkChange{DefaultInterface: lc.DefaultInterface, Addrs: slices.Clone(lc.Addrs)} // the receiver owns lc
	return replaced
}

// stateLocked is the LinkChange for p: every address of every up
// interface (loopback included; link-local, multicast and overlay
// addresses not, as linkmon and connmgr leave them out), sorted, and p's
// interface as the default one. m.mu must be held.
func (m *Monitor) stateLocked(p *path) (core.LinkChange, error) {
	if p.Status == StatusUnsatisfied {
		return core.LinkChange{}, nil
	}
	ifaces, err := listInterfaces()
	if err != nil {
		return core.LinkChange{}, fmt.Errorf("pathmon: listing interfaces: %w", err)
	}
	lc := core.LinkChange{DefaultInterface: p.Interface}
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagUp == 0 || ignoreInterface(ifaces[i].Name) {
			continue
		}
		addrs, err := interfaceAddrs(&ifaces[i])
		if err != nil {
			return core.LinkChange{}, fmt.Errorf("pathmon: addresses of %s: %w", ifaces[i].Name, err)
		}
		for _, a := range addrs {
			if pf, ok := prefixOf(a); ok && m.keep(pf.Addr()) {
				lc.Addrs = append(lc.Addrs, pf)
			}
		}
	}
	slices.SortFunc(lc.Addrs, comparePrefix)
	lc.Addrs = slices.Compact(lc.Addrs)
	return lc, nil
}

// comparePrefix gives a total order on netip.Prefix (address, then prefix
// length) so slices.Compact deduplicates deterministically even when an
// interface carries the same address under multiple masks (e.g. /64 and /128).
func comparePrefix(x, y netip.Prefix) int {
	return cmp.Or(x.Addr().Compare(y.Addr()), cmp.Compare(x.Bits(), y.Bits()))
}

// ignoreInterface reports Apple-internal virtual interfaces whose ephemeral
// ULA addresses (Terminus/Watch ipsec, AirDrop awdl, Continuity llw, CoreDevice
// anpi) are not routable WAN/LAN endpoints and otherwise cause spurious rebinds.
func ignoreInterface(name string) bool {
	for _, prefix := range []string{"ipsec", "awdl", "llw", "anpi"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (m *Monitor) keep(ip netip.Addr) bool {
	return !ip.IsLinkLocalUnicast() && !ip.IsMulticast() &&
		!slices.ContainsFunc(m.overlay, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// prefixOf converts an interface address (*net.IPNet) to a prefix,
// unmapping IPv4-in-IPv6.
func prefixOf(a net.Addr) (netip.Prefix, bool) {
	ipnet, ok := a.(*net.IPNet)
	if !ok {
		return netip.Prefix{}, false
	}
	ip, ok := netip.AddrFromSlice(ipnet.IP)
	ones, bits := ipnet.Mask.Size()
	if !ok || bits == 0 {
		return netip.Prefix{}, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
		if bits == 128 {
			ones -= 96
		}
	}
	return netip.PrefixFrom(ip, ones), true
}
