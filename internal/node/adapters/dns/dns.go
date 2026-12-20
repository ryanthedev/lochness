package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// OSConfig is what the OS resolver configuration points at the resolver:
// queries for MatchDomains (and, through SearchDomains, short names) go
// to Nameservers ([DNSConfig.ServiceAddr]). An empty MatchDomains never
// means "every name": Global does (plan 3 phase 7, while an exit node is
// chosen): every query goes to Nameservers, MatchDomains included.
type OSConfig struct {
	Nameservers   []netip.Addr
	MatchDomains  []string
	SearchDomains []string
	Global        bool
}

func (a OSConfig) equal(b OSConfig) bool {
	return slices.Equal(a.Nameservers, b.Nameservers) && slices.Equal(a.MatchDomains, b.MatchDomains) &&
		slices.Equal(a.SearchDomains, b.SearchDomains) && a.Global == b.Global
}

// OSConfigurator applies an OSConfig to the host (Set, which replaces
// what an earlier Set applied) and puts the host's own configuration back
// (Restore, also after a Set that failed half way).
type OSConfigurator interface {
	Set(ctx context.Context, cfg OSConfig) error
	Restore(ctx context.Context) error
}

// Defaults of Options.
const (
	// DefaultUpstreamTimeout bounds one upstream's answer.
	DefaultUpstreamTimeout = 2 * time.Second
	// forwardBudget bounds one query's forwarding over every upstream.
	forwardBudget = 5 * time.Second
	// MaxInFlight is how many queries are forwarded at once; more are
	// dropped (counted), so a flood from the host cannot pile up
	// goroutines and sockets.
	MaxInFlight = 64
	// MaxExitInFlight bounds an exit node's forwards per source (more get
	// SERVFAIL, counted: it is no amplifier), maxExitTotal over all
	// sources.
	MaxExitInFlight = 64
	maxExitTotal    = 1024
	// maxPendingVia bounds the queries forwarded to an exit node whose
	// answer is awaited (the oldest is forgotten first: its answer then
	// reaches the host from the exit node's address, which it ignores).
	maxPendingVia  = 256
	restoreTimeout = 10 * time.Second
)

// Options configure New.
type Options struct {
	// OS points the host's resolver configuration at the resolver; nil =
	// none (iOS, or a userspace node whose host has no route to the
	// service address).
	OS OSConfigurator
	// Inject writes a packet toward the host (the packet filter's
	// Inject). Required.
	Inject func(pkt []byte) error
	// InjectOut writes a packet toward WireGuard (the packet filter's
	// InjectOutbound): an exit node's DNS answers to its clients. nil =
	// this node cannot answer as an exit node (ExitDNS.Serve is ignored).
	InjectOut func(pkt []byte) error
	// HostResolvers are the upstreams when the DNSConfig names none: the
	// host's own resolvers as they were before lochness changed the OS
	// configuration (nil = none: other names get SERVFAIL). The service
	// address and loopback addresses among them are never asked.
	HostResolvers func() []netip.Addr
	// Dial opens upstream sockets (nil = net.Dialer); the exit-node
	// bypass hook (plan 3 phase 7) goes here, so a host resolver is
	// asked outside the tunnel. The forward to an exit node uses no
	// socket: it goes through the tunnel (Outbound rewrites the query).
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	Timeout time.Duration // per upstream; 0 = DefaultUpstreamTimeout
	Logf    func(format string, args ...any)
}

// Stats are the resolver's counters since New.
type Stats struct {
	Answered    uint64 // tailnet names answered locally
	Forwarded   uint64 // answers relayed from an upstream
	ServFail    uint64 // forwarded queries no upstream answered
	FormErr     uint64 // malformed or unsupported queries answered with an error
	Dropped     uint64 // host packets to the service address that were not a query we answer
	PeerDropped uint64 // packets from peers to the service address
	Busy        uint64 // queries dropped with MaxInFlight forwards running
	InjectFails uint64 // answers the TUN did not take
	ViaSent     uint64 // queries sent to the exit node through the tunnel
	ViaAnswered uint64 // their answers passed back to the host
	ExitServed  uint64 // queries a client of this exit node got answered (forwarded, REFUSED or SERVFAIL)
	ExitBusy    uint64 // client queries answered SERVFAIL past MaxExitInFlight
}

// Resolver is the MagicDNS resolver. Safe for concurrent use.
type Resolver struct {
	o    Options
	logf func(format string, args ...any)
	cfg  atomic.Pointer[config]

	ctx    context.Context
	cancel context.CancelFunc
	sem    chan struct{}
	wg     sync.WaitGroup

	mu     sync.Mutex // guards the OS state and closed, and orders wg.Add with Close's Wait
	closed bool
	osSet  bool // a Set ran since the last Restore (even one that failed)
	lastOS OSConfig
	svc    netip.Addr // the service address the OS points at (kept while an exit node holds the capture)

	pendMu sync.Mutex
	pend   []viaQuery // queries sent to the exit node, oldest first, at most maxPendingVia
	exitN  map[netip.Addr]int
	exitT  int

	answered, forwarded, servfail, formerr, dropped, peerDropped, busy, injectFails atomic.Uint64
	viaSent, viaAnswered, exitServed, exitBusy                                      atomic.Uint64
	upFails, injFails                                                               lf.Failures
}

// viaQuery is a host query sent on to the exit node: its answer comes
// back from via:53 to the host's port with the query's ID.
type viaQuery struct {
	via   netip.Addr
	sport uint16
	id    uint16
}

var _ core.DNS = (*Resolver)(nil)

// New returns a resolver that answers nothing until SetDNS.
func New(o Options) *Resolver {
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultUpstreamTimeout
	}
	r := &Resolver{o: o, logf: lf.Or(o.Logf), sem: make(chan struct{}, MaxInFlight), exitN: map[netip.Addr]int{}}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r
}

// errClosed is SetDNS's error after Close.
var errClosed = errors.New("dns: the resolver is closed")

// SetDNS implements core.DNS: from now on the resolver answers at
// cfg.ServiceAddr for the sources in self, and the OS configuration
// points there (every name, Global, while exit.Active); nil cfg with no
// exit node stops answering and restores the OS configuration. A nil cfg
// while exit.Active (MagicDNS lost with an exit node chosen) keeps the
// OS capture as it is and answers SERVFAIL at the service address the
// OS points at, so no name reaches the host's resolvers.
func (r *Resolver) SetDNS(ctx context.Context, cfg *wire.DNSConfig, self []netip.Prefix, exit core.ExitDNS) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errClosed
	}
	if r.o.InjectOut == nil {
		exit.Serve = false
	}
	switch {
	case cfg == nil && !exit.Active:
		r.cfg.Store(nil)
		r.svc = netip.Addr{}
		return r.restoreLocked(ctx)
	case cfg == nil:
		if !r.svc.IsValid() {
			r.cfg.Store(nil) // nothing captured, so nothing to answer
			return nil
		}
		exit.Via, exit.Serve, exit.AllowLAN = netip.Addr{}, false, false // every name SERVFAIL, LAN resolvers too
		r.cfg.Store(newConfig(&wire.DNSConfig{ServiceAddr: r.svc}, self, exit))
		r.logf("dns: MagicDNS is off on the server; the OS still points every name at %s, which answers SERVFAIL", r.svc)
		return nil
	}
	r.cfg.Store(newConfig(cfg, self, exit))
	r.svc = cfg.ServiceAddr
	if r.o.OS == nil {
		return nil
	}
	oc := OSConfig{Nameservers: []netip.Addr{cfg.ServiceAddr}, MatchDomains: []string{cfg.Suffix}, SearchDomains: slices.Clone(cfg.SearchDomains),
		Global: exit.Active}
	if r.osSet && oc.equal(r.lastOS) {
		return nil
	}
	r.osSet = true
	if err := r.o.OS.Set(ctx, oc); err != nil {
		r.lastOS = OSConfig{}
		return fmt.Errorf("dns: pointing the OS resolver at %s: %w", cfg.ServiceAddr, err)
	}
	r.lastOS = oc
	if oc.Global {
		r.logf("dns: OS resolver points every name at %s (an exit node is chosen)", cfg.ServiceAddr)
	} else {
		r.logf("dns: OS resolver points %v at %s", oc.MatchDomains, cfg.ServiceAddr)
	}
	return nil
}

// restoreLocked restores the OS configuration if a Set touched it. r.mu.
func (r *Resolver) restoreLocked(ctx context.Context) error {
	if r.o.OS == nil || !r.osSet {
		return nil
	}
	if err := r.o.OS.Restore(ctx); err != nil {
		return fmt.Errorf("dns: restoring the OS resolver configuration: %w", err)
	}
	r.osSet, r.lastOS = false, OSConfig{}
	r.logf("dns: OS resolver configuration restored")
	return nil
}

// Close stops answering, waits for the forwards in flight and restores
// the OS configuration (a clean daemon stop leaves the host as it was).
// SetDNS fails after it; Close again does nothing more.
func (r *Resolver) Close() error {
	r.mu.Lock()
	r.closed = true
	r.cfg.Store(nil)
	r.mu.Unlock()
	r.cancel()
	r.wg.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), restoreTimeout)
	defer cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.restoreLocked(ctx)
}

// Stats reads the counters.
func (r *Resolver) Stats() Stats {
	return Stats{Answered: r.answered.Load(), Forwarded: r.forwarded.Load(), ServFail: r.servfail.Load(), FormErr: r.formerr.Load(),
		Dropped: r.dropped.Load(), PeerDropped: r.peerDropped.Load(), Busy: r.busy.Load(), InjectFails: r.injectFails.Load(),
		ViaSent: r.viaSent.Load(), ViaAnswered: r.viaAnswered.Load(), ExitServed: r.exitServed.Load(), ExitBusy: r.exitBusy.Load()}
}

// toService reports whether pkt is an IPv4 packet to c's service address:
// a length check and four byte compares, so every other packet costs
// nothing.
func toService(c *config, pkt []byte) bool {
	return c != nil && len(pkt) >= 20 && pkt[0]>>4 == 4 && [4]byte(pkt[16:20]) == c.addr
}

// Inbound implements the packet filter's LocalService for packets from
// peers: everything addressed to the service address is taken (dropped),
// so the resolver is never an open resolver for the tailnet. With an
// exit node chosen, the exit node's answer to a query Outbound sent it
// is given back to the host as from the service address; on an exit
// node (ExitDNS.Serve), UDP 53 to its own IPv4 overlay address is its
// clients' DNS (serveExit) and TCP 53 there is dropped.
func (r *Resolver) Inbound(pkt []byte) bool {
	c := r.cfg.Load()
	if c == nil || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	if toService(c, pkt) {
		r.peerDropped.Add(1)
		return true
	}
	if c.exit.Via.IsValid() && [4]byte(pkt[12:16]) == c.exit.Via.As4() {
		r.fromVia(c, pkt)
		return false
	}
	if c.exit.Serve && [4]byte(pkt[16:20]) == c.self4 {
		return r.serveExit(c, pkt)
	}
	return false
}

// fromVia turns the exit node's answer to a query Outbound sent it back
// into an answer from the service address (in place); any other packet
// from the exit node is left as it is.
func (r *Resolver) fromVia(c *config, pkt []byte) {
	p, ok := parseUDP4(pkt)
	if !ok || p.proto != protoUDP || p.frag || p.sport != dnsPort || !c.self[p.dst] || len(p.payload) < 2 {
		return
	}
	q := viaQuery{via: p.src, sport: p.dport, id: binary.BigEndian.Uint16(p.payload)}
	r.pendMu.Lock()
	i := slices.Index(r.pend, q)
	if i >= 0 {
		r.pend = slices.Delete(r.pend, i, i+1)
	}
	r.pendMu.Unlock()
	if i >= 0 {
		rewriteAddr(pkt, 12, netip.AddrFrom4(c.addr))
		r.viaAnswered.Add(1)
	}
}

// Outbound implements the packet filter's LocalService for packets from
// the host: every packet to the service address is taken; a UDP query to
// port 53 from one of the node's own addresses is answered (locally, or
// forwarded off the TUN reader), anything else there is dropped.
func (r *Resolver) Outbound(pkt []byte) bool {
	c := r.cfg.Load()
	if !toService(c, pkt) {
		return false
	}
	p, ok := parseUDP4(pkt)
	if !ok || p.proto != protoUDP || p.frag || p.dport != dnsPort || !c.self[p.src] {
		r.dropped.Add(1)
		return true
	}
	qq, ok, formErr := parseQuery(p.payload)
	switch {
	case !ok:
		r.dropped.Add(1)
	case formErr:
		r.formerr.Add(1)
		r.reply(p, errorReply(qq, dnsmessage.RCodeFormatError, false))
	case qq.hdr.OpCode != 0:
		r.formerr.Add(1)
		r.reply(p, errorReply(qq, dnsmessage.RCodeNotImplemented, true))
	default:
		if key, local := c.local(qq.q.Name.String()); local {
			r.answered.Add(1)
			r.reply(p, c.answerLocal(qq, key))
			return true
		}
		if !c.exit.Active {
			r.forward(c, p, qq, nil)
			return true
		}
		return r.toExit(c, pkt, p, qq)
	}
	return true
}

// toExit sends a host query for a name outside the tailnet the exit
// node's way: with no exit node in use, SERVFAIL at once (fail closed,
// LAN resolvers included); with AllowLAN to the host's LAN-range
// resolvers when it has any (through the bypass Dial); else to the exit
// node, through the tunnel: the query is rewritten in place to Via:53
// and passed on (false: not taken), and its answer is turned back in
// Inbound. Never to another host resolver.
func (r *Resolver) toExit(c *config, pkt []byte, p udp4, qq query) bool {
	if !c.exit.Via.IsValid() {
		r.servfail.Add(1)
		r.reply(p, errorReply(qq, dnsmessage.RCodeServerFailure, true))
		return true
	}
	if c.exit.AllowLAN && r.o.HostResolvers != nil {
		if lan := slices.DeleteFunc(r.hostResolvers(c), func(a netip.Addr) bool { return !lanResolver(a) }); len(lan) > 0 {
			r.forward(c, p, qq, lan)
			return true
		}
	}
	q := viaQuery{via: c.exit.Via, sport: p.sport, id: qq.hdr.ID}
	r.pendMu.Lock()
	if !slices.Contains(r.pend, q) {
		if len(r.pend) == maxPendingVia {
			r.pend = slices.Delete(r.pend, 0, 1)
		}
		r.pend = append(r.pend, q)
	}
	r.pendMu.Unlock()
	rewriteAddr(pkt, 16, c.exit.Via)
	r.viaSent.Add(1)
	return false
}

// lanRanges are where a host resolver counts as on the LAN (lochness up
// --exit-node-allow-lan): private, ULA and link-local space.
var lanRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10")}

func lanResolver(a netip.Addr) bool {
	return slices.ContainsFunc(lanRanges, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// serveExit answers a client of this exit node (Inbound, so its filter
// allowed the source): UDP 53 to the node's own IPv4 overlay address is
// a query, forwarded to the host's resolvers with at most
// MaxExitInFlight per source (SERVFAIL past it, counted); a name in the
// tailnet's suffix gets REFUSED (clients answer those themselves, and
// the host's split DNS would send it back here). TCP 53 there is taken
// (dropped: no DNS over TCP in v1); anything else is not taken.
func (r *Resolver) serveExit(c *config, pkt []byte) bool {
	p, ok := parseUDP4(pkt)
	switch {
	case !ok || p.frag:
		return false
	case p.proto == protoTCP:
		return tcpDport(pkt) == dnsPort && r.dropOne()
	case p.proto != protoUDP || p.dport != dnsPort:
		return false
	}
	qq, ok, formErr := parseQuery(p.payload)
	switch {
	case !ok:
		r.dropped.Add(1)
	case formErr:
		r.exitAnswer(p, errorReply(qq, dnsmessage.RCodeFormatError, false))
	case qq.hdr.OpCode != 0:
		r.exitAnswer(p, errorReply(qq, dnsmessage.RCodeNotImplemented, true))
	default:
		if _, local := c.local(qq.q.Name.String()); local {
			r.exitAnswer(p, errorReply(qq, dnsmessage.RCodeRefused, true))
			return true
		}
		r.exitForward(c, p, qq)
	}
	return true
}

func (r *Resolver) dropOne() bool {
	r.dropped.Add(1)
	return true
}

// tcpDport is a TCP packet's destination port (0 when its header does
// not fit).
func tcpDport(pkt []byte) uint16 {
	ihl := int(pkt[0]&0x0f) * 4
	if len(pkt) < ihl+4 {
		return 0
	}
	return binary.BigEndian.Uint16(pkt[ihl+2:])
}

// exitAnswer writes resp to the exit node's client q came from, from the
// node's own address:53, through WireGuard.
func (r *Resolver) exitAnswer(q udp4, resp []byte) {
	if resp == nil { // a builder failure, as in reply
		r.dropped.Add(1)
		return
	}
	r.exitServed.Add(1)
	if err := r.o.InjectOut(buildUDP4(q.dst, q.src, dnsPort, q.sport, resp)); err != nil {
		r.injectFails.Add(1)
		if n, log := r.injFails.Fail(); log {
			r.logf("dns: writing an exit node answer to %s: %v (failure %d)", q.src, err, n)
		}
	}
}

// exitForward asks the host's resolvers for a client of this exit node,
// at most MaxExitInFlight per source and maxExitTotal in all (SERVFAIL
// past them, counted).
func (r *Resolver) exitForward(c *config, p udp4, qq query) {
	r.pendMu.Lock()
	busy := r.exitN[p.src] >= MaxExitInFlight || r.exitT >= maxExitTotal
	if !busy {
		r.exitN[p.src]++
		r.exitT++
	}
	r.pendMu.Unlock()
	if busy {
		r.exitBusy.Add(1)
		r.exitAnswer(p, errorReply(qq, dnsmessage.RCodeServerFailure, true))
		return
	}
	done := func() {
		r.pendMu.Lock()
		if r.exitN[p.src]--; r.exitN[p.src] == 0 {
			delete(r.exitN, p.src)
		}
		r.exitT--
		r.pendMu.Unlock()
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		done()
		r.dropped.Add(1)
		return
	}
	r.wg.Add(1)
	r.mu.Unlock()
	p.payload = slices.Clone(p.payload)
	go func() {
		defer r.wg.Done()
		defer done()
		resp := r.ask(c, p.payload, qq, r.hostResolvers(c))
		if r.ctx.Err() != nil {
			return
		}
		if resp == nil {
			r.servfail.Add(1)
			resp = errorReply(qq, dnsmessage.RCodeServerFailure, true)
		}
		r.exitAnswer(p, resp)
	}()
}

// hostResolvers is Options.HostResolvers without the service address,
// and without loopback addresses while an exit node is chosen (a stub
// such as 127.0.0.53 would then send the query back to lochness).
func (r *Resolver) hostResolvers(c *config) []netip.Addr {
	if r.o.HostResolvers == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(r.o.HostResolvers()), func(a netip.Addr) bool { // the caller's slice stays as it was
		// A loopback stub (systemd-resolved's 127.0.0.53, a local dnsmasq)
		// is a fine upstream until the OS points every name at the service
		// address (an exit node is chosen): then it would send them back.
		return a.Unmap() == netip.AddrFrom4(c.addr) || c.exit.Active && a.Unmap().IsLoopback()
	})
}

// reply writes resp back to the query's sender as from the service
// address; a nil resp (a builder failure) is dropped.
func (r *Resolver) reply(q udp4, resp []byte) {
	if resp == nil {
		r.dropped.Add(1)
		return
	}
	if err := r.o.Inject(buildUDP4(q.dst, q.src, dnsPort, q.sport, resp)); err != nil {
		r.injectFails.Add(1)
		if n, log := r.injFails.Fail(); log {
			r.logf("dns: writing an answer to %s: %v (failure %d)", q.src, err, n)
		}
		return
	}
	if n := r.injFails.Recover(); n > 0 {
		r.logf("dns: writing answers works again after %d failures", n)
	}
}

// forward hands a query for another name to a goroutine that asks ups
// (nil: the upstreams, ask's list), unless MaxInFlight are running
// (dropped) or the resolver is closed. The packet is valid only during
// Outbound, so the query is copied.
func (r *Resolver) forward(c *config, p udp4, qq query, ups []netip.Addr) {
	select {
	case r.sem <- struct{}{}:
	default:
		r.busy.Add(1)
		return
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		<-r.sem
		r.dropped.Add(1)
		return
	}
	r.wg.Add(1)
	r.mu.Unlock()
	p.payload = slices.Clone(p.payload)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		if ups == nil {
			ups = c.upstreams
			if len(ups) == 0 {
				ups = r.hostResolvers(c)
			}
		}
		resp := r.ask(c, p.payload, qq, ups)
		if r.ctx.Err() != nil { // Close: no answer and no SERVFAIL into a closing TUN
			return
		}
		if resp != nil {
			r.forwarded.Add(1)
			r.reply(p, resp)
			return
		}
		r.servfail.Add(1)
		r.reply(p, errorReply(qq, dnsmessage.RCodeServerFailure, true))
	}()
}

// ask sends the query to each of ups in turn (never the service address
// itself) within forwardBudget and returns the first answer that matches
// it, sized for the client; nil when none answered.
func (r *Resolver) ask(c *config, msg []byte, qq query, ups []netip.Addr) []byte {
	ctx, cancel := context.WithTimeout(r.ctx, forwardBudget)
	defer cancel()
	for _, up := range ups {
		if up.Unmap() == netip.AddrFrom4(c.addr) || ctx.Err() != nil { // ::ffff:<service> is the service too
			continue
		}
		resp, err := r.askOne(ctx, netip.AddrPortFrom(up, dnsPort), msg, qq)
		if err == nil {
			if n := r.upFails.Recover(); n > 0 {
				r.logf("dns: upstreams answer again after %d failures", n)
			}
			return resp
		}
		if n, log := r.upFails.Fail(); log && r.ctx.Err() == nil {
			r.logf("dns: upstream %s: %v (failure %d)", up, err, n)
		}
	}
	return nil
}

// errNoAnswer: the upstream sent nothing that answers the query in time.
var errNoAnswer = errors.New("no matching answer")

// askOne asks one upstream over a connected UDP socket (so only its
// address can answer) and waits for a datagram that answers the query.
func (r *Resolver) askOne(ctx context.Context, up netip.AddrPort, msg []byte, qq query) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.o.Timeout)
	defer cancel()
	conn, err := r.o.Dial(ctx, "udp", up.String())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() }) // ends a Read blocked past ctx (Close or the budget)
	defer stop()
	defer conn.Close()
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, MaxUDPSize+1) // one byte more than any client takes: a longer answer is truncated anyway
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w within %v", errNoAnswer, r.o.Timeout)
			}
			return nil, err
		}
		if resp, ok := fitUpstream(qq, buf[:n]); ok {
			return slices.Clone(resp), nil
		}
	}
}
