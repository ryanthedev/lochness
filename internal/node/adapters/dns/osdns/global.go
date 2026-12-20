package osdns

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// kindGlobal: macOS, the SystemConfiguration dynamic-store entry
// lochness set as the default resolver while an exit node is chosen
// (Path: globalKey; Value: the host's resolvers saved before, comma
// separated, for the log).
const kindGlobal = "global-dns"

// globalKey is lochness's one fixed dynamic-store service key for its
// default resolver. It names no real network service; undo always
// removes this key, never a path read from the journal.
const globalKey = "State:/Network/Service/6C6F6368-6E65-7373-8000-6578697464E5/DNS"

// A Global Set (an exit node is chosen) makes the host send every name
// to cfg.Nameservers: on macOS a dynamic-store default resolver (an
// empty SupplementalMatchDomains: /etc/resolver cannot express one),
// written through scutil and journaled first (setGlobalDarwin); on Linux
// with resolved the "~." routing domain and default-route on the tunnel
// link (setResolved); a managed resolv.conf names only the service
// address already.
//
// saveHostResolvers, before the first Global Set changes anything, saves
// the host's resolvers: while Global holds they are what HostResolvers
// returns, so the forwarder never reads them back from a configuration
// lochness changed.
func (c *Configurator) saveHostResolvers(cfg dns.OSConfig) {
	c.mu.Lock()
	on, own := c.global, slices.Concat(c.servers, cfg.Nameservers)
	c.mu.Unlock()
	if !cfg.Global || on {
		return
	}
	// Before this Set changes anything; never a loopback stub (with every
	// name captured it would send them back to lochness), nor lochness's
	// own nameservers (rework minor 3: the split Set before, or a managed
	// resolv.conf, may already name the service address, which would loop
	// the same way).
	saved := slices.DeleteFunc(c.hostResolvers(true), func(a netip.Addr) bool {
		return a.Unmap().IsLoopback() || slices.Contains(own, a.Unmap())
	})
	c.mu.Lock()
	c.saved, c.global = saved, true
	c.mu.Unlock()
}

// setGlobalDarwin writes (cfg.Global) or removes the default resolver
// entry, journaled before it is written.
func (c *Configurator) setGlobalDarwin(ctx context.Context, cfg dns.OSConfig) error {
	entries, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	has := slices.ContainsFunc(entries, func(e osjournal.Entry) bool { return e.Kind == kindGlobal })
	if !cfg.Global {
		if !has {
			return nil
		}
		if err := c.removeGlobal(ctx); err != nil {
			return err
		}
		return c.dropJournaled(kindGlobal)
	}
	if !has {
		c.mu.Lock()
		saved := c.saved
		c.mu.Unlock()
		e := osjournal.Entry{Kind: kindGlobal, Path: globalKey, Value: joinAddrs(saved)}
		if err := c.save(append(entries, e)); err != nil {
			return fmt.Errorf("osdns: %w", err)
		}
	}
	return c.scutil(ctx, "set", globalScript(cfg), "")
}

// globalScript is the scutil script setting lochness's default resolver
// (the same keys Tailscale's standalone daemon sets).
func globalScript(cfg dns.OSConfig) string {
	var b strings.Builder
	b.WriteString("d.init\nd.add SearchOrder # 100000\nd.add ServerAddresses *")
	for _, a := range cfg.Nameservers {
		b.WriteString(" " + a.String())
	}
	b.WriteString("\nd.add SupplementalMatchDomains * \"\"\n")
	if len(cfg.SearchDomains) > 0 {
		b.WriteString("d.add SearchDomains * " + strings.Join(cfg.SearchDomains, " ") + "\n")
	}
	b.WriteString("set " + globalKey + "\nquit\n")
	return b.String()
}

// removeGlobal removes lochness's default resolver entry; one that is
// not there is fine.
func (c *Configurator) removeGlobal(ctx context.Context) error {
	return c.scutil(ctx, "remove", "remove "+globalKey+"\nquit\n", "No such key")
}

// scutil runs script (what: its verb, for the error) through scutil,
// which exits 0 even when a command fails: any output but ok ("" always
// is) is its failure.
func (c *Configurator) scutil(ctx context.Context, what, script, ok string) error {
	out, err := c.o.RunInput(ctx, []byte(script), "scutil")
	out = bytes.TrimSpace(out)
	if err != nil || len(out) > 0 && (ok == "" || !strings.Contains(string(out), ok)) {
		return fmt.Errorf("osdns: scutil %s %s: %v: %q", what, globalKey, err, out[:min(len(out), 512)])
	}
	return nil
}

// dropJournaled removes every entry of kind from the journal.
func (c *Configurator) dropJournaled(kind string) error {
	entries, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	if err := c.save(slices.DeleteFunc(entries, func(e osjournal.Entry) bool { return e.Kind == kind })); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	return nil
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ",")
}
