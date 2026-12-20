package dns

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// Answer sizes: a query without EDNS0 gets at most 512 bytes (RFC 1035),
// one with EDNS0 at most what it offers, capped at MaxUDPSize (the DNS
// flag day 2020 size, which fits a 1280-byte IPv6 MTU).
const (
	minUDPSize = 512
	MaxUDPSize = 1232
	recordTTL  = 600 // seconds; addresses change only with a re-registration
)

// config is one applied DNSConfig, prepared for lookups: read without a
// lock by the TUN reader.
type config struct {
	suffix    string                  // lowercase, no trailing dot
	addr      [4]byte                 // the service address
	records   map[string][]netip.Addr // lowercase FQDN, no trailing dot
	self      map[netip.Addr]bool     // the node's own addresses: the only sources answered
	upstreams []netip.Addr            // DNSConfig.Upstreams; empty = Options.HostResolvers
	exit      core.ExitDNS            // the exit node's part (plan 3 phase 7)
	self4     [4]byte                 // the node's IPv4 overlay address (an exit node's DNS endpoint)
}

// newConfig prepares c. A config with no suffix (MagicDNS lost while an
// exit node is chosen) has no tailnet name: every query is forwarded,
// which with no exit node in use is SERVFAIL.
func newConfig(c *wire.DNSConfig, self []netip.Prefix, exit core.ExitDNS) *config {
	cfg := &config{suffix: c.Suffix, addr: c.ServiceAddr.As4(), records: c.Records, upstreams: c.Upstreams, exit: exit,
		self: make(map[netip.Addr]bool, len(self))}
	for _, p := range self {
		cfg.self[p.Addr()] = true
		if p.Addr().Is4() && cfg.self4 == [4]byte{} {
			cfg.self4 = p.Addr().As4()
		}
	}
	return cfg
}

// query is a parsed question with what its answer needs.
type query struct {
	hdr  dnsmessage.Header
	q    dnsmessage.Question
	edns bool
	max  int // the largest answer the client takes
}

// parseQuery reads a query. ok false: not even a header (drop it);
// formErr: a header but no single well-formed question.
func parseQuery(msg []byte) (qq query, ok, formErr bool) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil || h.Response {
		return qq, false, false
	}
	qq.hdr, qq.max = h, minUDPSize
	if qq.q, err = p.Question(); err != nil {
		return qq, true, true
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return qq, true, true // a second question, or a broken section
	}
	if p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return qq, true, true
	}
	for {
		rh, err := p.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			return qq, true, false
		}
		if err != nil {
			return qq, true, true
		}
		if rh.Type == dnsmessage.TypeOPT {
			qq.edns, qq.max = true, min(max(int(rh.Class), minUDPSize), MaxUDPSize)
		}
		if p.SkipAdditional() != nil {
			return qq, true, true
		}
	}
}

// local reports whether name (as asked) is the tailnet's: the suffix, a
// name under it, or a bare label that is a record's. key is the record
// name to look up.
func (c *config) local(name string) (key string, ok bool) {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	switch {
	case c.suffix == "":
	case n == c.suffix || strings.HasSuffix(n, "."+c.suffix):
		return n, true
	case !strings.Contains(n, "."):
		if _, found := c.records[n+"."+c.suffix]; found {
			return n + "." + c.suffix, true
		}
	}
	return "", false
}

// answerLocal is the answer to a query for one of the tailnet's names
// (key, from local): its addresses of the asked type, NOERROR with none
// for another type or the suffix itself, NXDOMAIN for a name it does not
// know, REFUSED for a class other than IN.
func (c *config) answerLocal(qq query, key string) []byte {
	h := replyHeader(qq.hdr, dnsmessage.RCodeSuccess)
	h.Authoritative = true
	addrs, found := c.records[key]
	switch {
	case qq.q.Class != dnsmessage.ClassINET:
		h.RCode, h.Authoritative = dnsmessage.RCodeRefused, false
	case !found && key != c.suffix:
		h.RCode = dnsmessage.RCodeNameError
	}
	var answers []netip.Addr
	if h.RCode == dnsmessage.RCodeSuccess {
		for _, a := range addrs {
			if qq.q.Type == dnsmessage.TypeA && a.Is4() || qq.q.Type == dnsmessage.TypeAAAA && a.Is6() {
				answers = append(answers, a)
			}
		}
	}
	rrs := make([]dnsmessage.Resource, len(answers))
	for i, a := range answers {
		rrs[i].Header = dnsmessage.ResourceHeader{Name: qq.q.Name, Class: dnsmessage.ClassINET, TTL: recordTTL}
		if a.Is4() {
			rrs[i].Body = &dnsmessage.AResource{A: a.As4()}
		} else {
			rrs[i].Body = &dnsmessage.AAAAResource{AAAA: a.As16()}
		}
	}
	resp := build(qq, h, rrs)
	if len(resp) > qq.max {
		return truncated(qq)
	}
	return resp
}

// replyHeader is the header of the answer to a query with header q.
func replyHeader(q dnsmessage.Header, rcode dnsmessage.RCode) dnsmessage.Header {
	return dnsmessage.Header{ID: q.ID, Response: true, OpCode: q.OpCode, RecursionDesired: q.RecursionDesired,
		RecursionAvailable: true, RCode: rcode}
}

// errorReply is an answer with rcode and no records; withQuestion echoes
// the question (false when it did not parse).
func errorReply(qq query, rcode dnsmessage.RCode, withQuestion bool) []byte {
	if !withQuestion {
		return build(query{hdr: qq.hdr}, replyHeader(qq.hdr, rcode), nil)
	}
	return build(qq, replyHeader(qq.hdr, rcode), nil)
}

// truncated is an empty answer with TC set, so the client retries over
// TCP (which v1 does not answer: see the package comment).
func truncated(qq query) []byte {
	h := replyHeader(qq.hdr, dnsmessage.RCodeSuccess)
	h.Truncated = true
	return build(qq, h, nil)
}

// build is a message with header h, qq's question (unless its name is
// empty), answers, and an OPT record when the query had one. nil when it
// does not pack (the caller drops the query).
func build(qq query, h dnsmessage.Header, answers []dnsmessage.Resource) []byte {
	m := dnsmessage.Message{Header: h, Answers: answers}
	if qq.q.Name.Length > 0 {
		m.Questions = []dnsmessage.Question{qq.q}
	}
	if qq.edns {
		opt := dnsmessage.Resource{Body: &dnsmessage.OPTResource{}}
		opt.Header.SetEDNS0(MaxUDPSize, dnsmessage.RCodeSuccess, false) // drop: SetEDNS0 always returns nil (x/net v0.62.0, message.go:1759)
		m.Additionals = []dnsmessage.Resource{opt}
	}
	msg, err := m.AppendPack(make([]byte, 0, minUDPSize))
	if err != nil {
		return nil
	}
	return msg
}

// fitUpstream checks an upstream's answer against the query (its ID and
// question, so a stray or spoofed datagram is ignored) and returns it
// sized for the client: whole, or truncated when it is larger than the
// client takes. ok false: not the answer to this query.
func fitUpstream(qq query, resp []byte) ([]byte, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != qq.hdr.ID {
		return nil, false
	}
	q, err := p.Question()
	if err != nil || q.Type != qq.q.Type || q.Class != qq.q.Class || !strings.EqualFold(q.Name.String(), qq.q.Name.String()) {
		return nil, false
	}
	if len(resp) > qq.max {
		return truncated(qq), true
	}
	return resp, true
}

// Lookup errors.
var (
	ErrOff        = errors.New("dns: MagicDNS is off (the server sends no DNS configuration)")
	ErrNotTailnet = errors.New("dns: not a tailnet name")
	ErrNoName     = errors.New("dns: no such tailnet name")
)

// Lookup answers name from the tailnet's records as a query to the
// service address is answered locally (a name under the suffix, or a
// bare label that is a record's), without a packet: the iOS app's
// "resolve name" field (lc_resolve). fqdn is the record name looked up;
// the suffix itself has no addresses. A name outside the tailnet is
// ErrNotTailnet: the OS resolves it (through the exit node's DNS
// endpoint while one is chosen).
func (r *Resolver) Lookup(name string) (fqdn string, addrs []netip.Addr, err error) {
	c := r.cfg.Load()
	if c == nil || c.suffix == "" {
		return "", nil, ErrOff
	}
	key, ok := c.local(name)
	if !ok {
		return "", nil, fmt.Errorf("%w: %q is not under %s", ErrNotTailnet, name, c.suffix)
	}
	a, found := c.records[key]
	if !found && key != c.suffix {
		return key, nil, fmt.Errorf("%w: %s", ErrNoName, key)
	}
	return key, slices.Clone(a), nil
}
