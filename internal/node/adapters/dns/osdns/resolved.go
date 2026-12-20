package osdns

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// resolvedManages reports whether systemd-resolved owns resolv.conf (a
// symlink into /run/systemd/resolve, or a file naming resolved's stub, as
// resolved writes it) and resolvectl is installed.
func (c *Configurator) resolvedManages() bool {
	if _, err := c.o.LookPath("resolvectl"); err != nil {
		return false
	}
	path := c.o.path(resolvConf)
	if target, err := os.Readlink(path); err == nil && strings.Contains(target, "systemd/resolve") {
		return true
	}
	data, err := readRegular(path, true)
	return err == nil && strings.Contains(string(data), "systemd-resolved")
}

// setResolved gives the tunnel link resolved's DNS settings: its
// nameservers, the search domains (which also route their names to it)
// and the other match domains as routing-only ("~") domains; with
// cfg.Global also "~." and default-route, so every name goes to it, and
// default-route off again when a global Set (wasGlobal) is followed by a
// split one. The link is journaled first; Restore and Recover revert it.
func (c *Configurator) setResolved(ctx context.Context, cfg dns.OSConfig, wasGlobal bool) error {
	dev, err := c.o.TUNName()
	if err != nil {
		return fmt.Errorf("osdns: the tunnel interface: %w", err)
	}
	entries, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	if !slices.ContainsFunc(entries, func(e osjournal.Entry) bool { return e.Kind == kindResolved && e.Dev == dev }) {
		if err := c.save(append(entries, osjournal.Entry{Kind: kindResolved, Dev: dev})); err != nil {
			return fmt.Errorf("osdns: %w", err)
		}
	}
	servers := []string{"dns", dev}
	for _, a := range cfg.Nameservers {
		servers = append(servers, a.String())
	}
	domains := append([]string{"domain", dev}, cfg.SearchDomains...)
	for _, d := range cfg.MatchDomains {
		if !slices.Contains(cfg.SearchDomains, d) {
			domains = append(domains, "~"+d)
		}
	}
	cmds := [][]string{servers, domains}
	switch {
	case cfg.Global:
		cmds[1] = append(cmds[1], "~.")
		cmds = append(cmds, []string{"default-route", dev, "yes"})
	case wasGlobal:
		cmds = append(cmds, []string{"default-route", dev, "no"})
	}
	for _, args := range cmds {
		if err := c.run(ctx, "resolvectl", args...); err != nil {
			return fmt.Errorf("osdns: %w", err)
		}
	}
	return nil
}
