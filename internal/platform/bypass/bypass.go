// Package bypass keeps the node's own sockets out of its tunnel: the
// control connection, the DERP connections, the peer UDP sockets and the
// MagicDNS forwarder's host-resolver sockets. While an exit node is
// chosen the tunnel holds the default routes, and a socket of these that
// followed them would carry lochness's own traffic into lochness (a
// routing loop).
//
// On Linux a socket gets lochness's firewall mark (Mark); osrouter's
// policy rule sends only unmarked traffic to the tunnel's table. On
// macOS a socket is bound to the default route's interface
// (IP_BOUND_IF/IPV6_BOUND_IF), which the core's link monitor reports
// (LinkChange.DefaultInterface, through SetDefaultInterface); it never
// reads the route table or runs a command, so iOS can use it as well.
// It builds for Linux and macOS (iOS included) only, the platforms v1
// runs a tunnel on.
package bypass

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
)

// Mark is lochness's firewall mark on Linux, and Mask the bits of it
// lochness owns (one bit, clear of Tailscale's 0xff0000).
const (
	Mark = 0x2000000
	Mask = Mark
)

// ErrNoDefaultInterface is a macOS socket refused while an exit node's
// default routes are in the tunnel and no default interface is known.
var ErrNoDefaultInterface = errors.New("bypass: no default interface to bind to while the exit node's default routes are in the tunnel")

// Options configure New; the zero value uses the OS.
type Options struct {
	// Setsockopt sets an integer socket option (nil = the OS's
	// setsockopt).
	Setsockopt func(fd, level, opt, value int) error
	// InterfaceIndex is the index of the interface named name (nil =
	// net.InterfaceByName).
	InterfaceIndex func(name string) (int, error)
	// Resolvers, when set and not empty, are the name servers Dial and
	// DialResolver look host names up at, through the hook, instead of
	// the OS's: while an exit node is chosen the OS sends every name to
	// MagicDNS, which answers through the exit node, so the server's or
	// a DERP relay's name could not be found once that node is gone.
	// cmd/lochnessd passes the host's resolvers saved before the capture
	// (empty while there is none).
	Resolvers func() []netip.AddrPort
}

// Hook marks or binds every socket made through its Dialer, Dial or
// ListenConfig. It is safe for concurrent use.
type Hook struct {
	o Options

	mu     sync.Mutex
	iface  string         // the default route's interface; "" = none
	index  int            // its index (macOS binds to it); 0 = none or unknown
	tunnel []netip.Prefix // the tunnel's routes other than the defaults (SetTunnelRoutes)
	exit   bool           // a default route is among them (an exit node is chosen)
	next   atomic.Uint32  // the next of Options.Resolvers a lookup asks
}

// New returns a hook.
func New(o Options) *Hook {
	if o.Setsockopt == nil {
		o.Setsockopt = setsockopt
	}
	if o.InterfaceIndex == nil {
		o.InterfaceIndex = func(name string) (int, error) {
			ifc, err := net.InterfaceByName(name)
			if err != nil {
				return 0, err
			}
			return ifc.Index, nil
		}
	}
	return &Hook{o: o}
}

// SetDefaultInterface records the default route's interface (""= none),
// which later sockets are bound to on macOS. Call it before the sockets
// that follow a link change are made. A name whose index cannot be read
// leaves sockets unbound, and is the error.
func (h *Hook) SetDefaultInterface(name string) error {
	idx := 0
	var err error
	if name != "" {
		if idx, err = h.o.InterfaceIndex(name); err != nil {
			idx, err = 0, fmt.Errorf("bypass: the default interface %s: %w", name, err)
		}
	}
	h.mu.Lock()
	h.iface, h.index = name, idx
	h.mu.Unlock()
	return err
}

// DefaultInterface is the interface SetDefaultInterface last recorded.
func (h *Hook) DefaultInterface() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.iface
}

// binding is the default interface's index and whether a default route
// is in the tunnel.
func (h *Hook) binding() (index int, exit bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.index, h.exit
}

func (h *Hook) defaultIndex() int {
	idx, _ := h.binding()
	return idx
}

// Control is a net.Dialer and net.ListenConfig Control function: it
// marks or binds the socket before it connects or binds. A socket it
// cannot mark or bind is not used (the error), rather than one that
// could loop into the tunnel.
func (h *Hook) Control(network, address string, c syscall.RawConn) error {
	var err error
	if cerr := c.Control(func(fd uintptr) { err = h.apply(int(fd), network, address) }); cerr != nil {
		return fmt.Errorf("bypass: %w", cerr)
	}
	return err
}

// Dialer is a net.Dialer whose sockets carry the hook, and whose name
// lookups go to Options.Resolvers while it names any.
func (h *Hook) Dialer() *net.Dialer {
	d := &net.Dialer{Control: h.Control}
	if h.o.Resolvers == nil {
		return d
	}
	if rs := h.o.Resolvers(); len(rs) > 0 {
		d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Each lookup tries the servers in turn (Go's resolver retries
			// on failure; the next try gets the next server).
			i := int(h.next.Add(1)-1) % len(rs)
			return (&net.Dialer{Control: h.Control}).DialContext(ctx, network, rs[i].String())
		}}
	}
	return d
}

// Dial dials through Dialer: the Dial option of the control, connmgr
// (DERP) and dns adapters.
func (h *Hook) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return h.Dialer().DialContext(ctx, network, address)
}

// LookupNetIP resolves host as Dialer's lookups do (Options.Resolvers
// while they name any, else the OS's): connmgr's STUN server names.
func (h *Hook) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r := h.Dialer().Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	return r.LookupNetIP(ctx, network, host)
}

// ListenConfig is a net.ListenConfig whose sockets carry the hook:
// connmgr's peer UDP sockets.
func (h *Hook) ListenConfig() *net.ListenConfig { return &net.ListenConfig{Control: h.Control} }

// SetTunnelRoutes records the tunnel's own routes (the overlay, the
// MagicDNS address, accepted subnet routes; default routes are ignored):
// DialResolver leaves a destination inside them to the routes.
//
// A default route among them (an exit node is chosen) also makes macOS
// refuse a socket it cannot bind (no default interface known): unbound,
// it would follow the default route into the tunnel.
func (h *Hook) SetTunnelRoutes(routes []netip.Prefix) {
	rs := slices.DeleteFunc(slices.Clone(routes), func(p netip.Prefix) bool { return p.Bits() == 0 })
	h.mu.Lock()
	h.tunnel, h.exit = rs, len(rs) != len(routes)
	h.mu.Unlock()
}

// DialResolver dials a DNS upstream (the MagicDNS forwarder's Dial): one
// inside the tunnel's routes (a resolver on the overlay or behind an
// accepted subnet route) with a plain dialer, so it follows those routes
// into the tunnel; any other through Dial, so it never follows an exit
// node's default routes. (The control and DERP connections always use
// Dial: their server must stay off the tunnel even when a route covers
// it.)
func (h *Hook) DialResolver(ctx context.Context, network, address string) (net.Conn, error) {
	if ap, err := netip.ParseAddrPort(address); err == nil && h.inTunnel(ap.Addr().Unmap()) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return h.Dial(ctx, network, address)
}

// TunnelRoutes is what SetTunnelRoutes last recorded (the defaults
// included).
func (h *Hook) TunnelRoutes() []netip.Prefix {
	h.mu.Lock()
	defer h.mu.Unlock()
	rs := slices.Clone(h.tunnel)
	if h.exit {
		rs = append(rs, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"))
	}
	return rs
}

func (h *Hook) inTunnel(a netip.Addr) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.ContainsFunc(h.tunnel, func(p netip.Prefix) bool { return p.Contains(a) })
}
