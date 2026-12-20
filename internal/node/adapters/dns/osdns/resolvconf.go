package osdns

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

const resolvConf = "/etc/resolv.conf"

// resolvFile is the part of a resolv.conf lochness keeps or reads.
type resolvFile struct {
	nameservers []netip.Addr
	search      []string // "search" and "domain" lines, in order
	options     []string // whole "options" lines
}

// parseResolvConf reads the nameserver, search, domain and options lines
// of a resolv.conf, comments (from # or ; to the line's end) stripped;
// anything else (sortlist, junk) is skipped.
func parseResolvConf(data []byte) resolvFile {
	var f resolvFile
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#") // resolv.conf comments start with # or ;
		line, _, _ = strings.Cut(line, ";")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				f.nameservers = append(f.nameservers, a)
			}
		case "search", "domain":
			f.search = append(f.search, fields[1:]...)
		case "options":
			f.options = append(f.options, strings.Join(fields, " "))
		}
	}
	return f
}

// managedResolvConf is the resolv.conf lochness writes: Header, cfg's
// nameservers, cfg's search domains before the original's, and the
// original's options.
func managedResolvConf(cfg dns.OSConfig, orig resolvFile) []byte {
	var b strings.Builder
	b.WriteString(Header)
	for _, a := range cfg.Nameservers {
		fmt.Fprintf(&b, "nameserver %s\n", a)
	}
	search := slices.Clone(cfg.SearchDomains)
	for _, d := range orig.search {
		if !slices.Contains(search, d) {
			search = append(search, d)
		}
	}
	if len(search) > 0 {
		fmt.Fprintf(&b, "search %s\n", strings.Join(search, " "))
	}
	for _, o := range orig.options {
		b.WriteString(o + "\n")
	}
	return []byte(b.String())
}

func (c *Configurator) backupPath() string { return filepath.Join(c.o.StateDir, backupName) }

// setResolvConf manages /etc/resolv.conf: the first Set saves the
// original in the state directory and journals it, then every Set writes
// the managed file over it in place (not by rename: /etc/resolv.conf is
// often a bind mount, as in network namespaces, or a symlink another tool
// owns, and a rename would fail on the one and replace the other).
func (c *Configurator) setResolvConf(cfg dns.OSConfig) error {
	path := c.o.path(resolvConf)
	entries, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	// Journaled before the original is saved and the file written: a
	// crash in between leaves the original in place, which recovery sees
	// (no Header) and leaves alone.
	if !slices.ContainsFunc(entries, func(e osjournal.Entry) bool { return e.Kind == kindResolvConf }) {
		if err := c.save(append(entries, osjournal.Entry{Kind: kindResolvConf, Path: path})); err != nil {
			return fmt.Errorf("osdns: %w", err)
		}
	}
	orig, err := atomicfs.Read(c.backupPath(), 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		if orig, err = c.saveOriginal(path); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("osdns: reading the original %s: %w", path, err)
	}
	if err := os.WriteFile(path, managedResolvConf(cfg, parseResolvConf(orig)), 0o644); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	return nil
}

// saveOriginal copies path (missing = empty) to the backup in the state
// directory and returns it.
func (c *Configurator) saveOriginal(path string) ([]byte, error) {
	orig, err := readRegular(path, true)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("osdns: %w", err)
	}
	if bytes.HasPrefix(orig, []byte(Header)) {
		// Ours, from a run whose journal or backup is gone: the original
		// is lost, and this file is what a restore will put back.
		c.o.Logf("osdns: %s is a lochness file with no saved original; the original is lost", path)
	}
	if err := atomicfs.Replace(c.backupPath(), orig, 0o600); err != nil {
		return nil, fmt.Errorf("osdns: saving the original %s: %w", path, err)
	}
	return orig, nil
}

// restoreResolvConf puts the original back (in place) if path still
// holds lochness's file; one another tool rewrote meanwhile is left. The
// backup is removed either way.
func (c *Configurator) restoreResolvConf(path string) error {
	cur, err := readRegular(path, true)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if bytes.HasPrefix(cur, []byte(Header)) {
		orig, err := atomicfs.Read(c.backupPath(), 0o600)
		if err != nil {
			return fmt.Errorf("reading the original: %w", err)
		}
		if err := os.WriteFile(path, orig, 0o644); err != nil {
			return err
		}
	} else {
		c.o.Logf("osdns: %s was rewritten by another tool while lochness managed it; leaving it as it is", path)
	}
	if err := os.Remove(c.backupPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// readResolvConfSource is the resolv.conf whose nameservers are the
// host's own: the saved original while lochness manages the file, else
// the current one.
func (c *Configurator) readResolvConfSource(uplinks bool) ([]byte, error) {
	if c.mode == kindResolvConf {
		if orig, err := atomicfs.Read(c.backupPath(), 0o600); err == nil {
			return orig, nil
		}
	}
	if uplinks && c.mode == kindResolved {
		return readRegular(c.o.path(resolvedUplinks), true)
	}
	return readRegular(c.o.path(resolvConf), true)
}

// resolvedUplinks is systemd-resolved's list of the links' own DNS
// servers, in resolv.conf form.
const resolvedUplinks = "/run/systemd/resolve/resolv.conf"
