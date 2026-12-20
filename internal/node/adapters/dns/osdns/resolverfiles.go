package osdns

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/node/adapters/dns"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
	"github.com/ryanthedev/lochness/internal/platform/osjournal"
)

// resolverDir is macOS's split-DNS directory: a file named after a domain
// sends that domain's queries to its nameservers.
const resolverDir = "/etc/resolver"

// searchFile carries the search domains: a "search" line in any resolver
// file is honoured (Tailscale uses search.tailscale the same way; the
// name is lochness's own, so the two never touch each other's).
const searchFile = "search.lochness"

// setResolverFiles writes one resolver file per match domain and the
// search file, journaled first, and removes the files of an earlier Set
// it no longer wants. A file of that name that lochness did not write is
// never replaced: Set fails instead.
func (c *Configurator) setResolverFiles(cfg dns.OSConfig) error {
	dir := c.o.path(resolverDir)
	var ns strings.Builder
	ns.WriteString(Header)
	for _, a := range cfg.Nameservers {
		fmt.Fprintf(&ns, "nameserver %s\n", a)
	}
	want := map[string][]byte{}
	for _, d := range cfg.MatchDomains {
		want[filepath.Join(dir, d)] = []byte(ns.String())
	}
	if len(cfg.SearchDomains) > 0 {
		// A match domain named like the search file (the suffix
		// "search.lochness") shares it: its nameservers and the search
		// line in one file, which macOS honours both ways.
		p := filepath.Join(dir, searchFile)
		body, shared := want[p]
		if !shared {
			body = []byte(Header)
		}
		want[p] = append(body, "search "+strings.Join(cfg.SearchDomains, " ")+"\n"...)
	}
	old, err := c.journal.Load()
	if err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	paths := make([]string, 0, len(want))
	for p := range want {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	for _, p := range paths {
		switch mine, err := ours(p); {
		case err != nil:
			return fmt.Errorf("osdns: %w", err)
		case !mine:
			return fmt.Errorf("osdns: %s exists and lochness did not write it; leaving it alone", p)
		}
	}
	// Journal everything that may exist once this Set is done (the old
	// files are removed below), then write.
	next := slices.Clone(old)
	for _, p := range paths {
		if !slices.ContainsFunc(next, func(e osjournal.Entry) bool { return e.Path == p }) {
			next = append(next, osjournal.Entry{Kind: kindResolverFile, Path: p})
		}
	}
	if err := c.save(next); err != nil {
		return fmt.Errorf("osdns: %w", err)
	}
	for _, p := range paths {
		if err := atomicfs.Replace(p, want[p], 0o644); err != nil {
			return fmt.Errorf("osdns: %w", err)
		}
	}
	kept := next[:0]
	var errs []error
	for _, e := range next {
		if _, keep := want[e.Path]; keep || e.Kind != kindResolverFile {
			kept = append(kept, e)
		} else if err := removeOurs(e.Path, c.o.Logf); err != nil {
			errs = append(errs, err)
			kept = append(kept, e)
		}
	}
	if err := c.save(kept); err != nil {
		errs = append(errs, fmt.Errorf("osdns: %w", err))
	}
	return errors.Join(errs...)
}

// ours reports whether path is free for lochness to write: missing, or a
// regular file starting with Header. Anything else (a symlink, dangling
// or not, a FIFO, a directory) is not lochness's and is never read.
func ours(path string) (bool, error) {
	data, err := readRegular(path, false)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case errors.Is(err, errNotRegular):
		return false, nil
	case err != nil:
		return false, err
	}
	return bytes.HasPrefix(data, []byte(Header)), nil
}

// removeOurs removes path if lochness wrote it; a missing file is fine,
// another tool's file (or anything not a regular file) is left (logged).
func removeOurs(path string, logf func(string, ...any)) error {
	data, err := readRegular(path, false)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil && !errors.Is(err, errNotRegular):
		return err
	case err != nil || !bytes.HasPrefix(data, []byte(Header)):
		logf("osdns: %s was replaced by something other than lochness; leaving it", path)
		return nil
	}
	return os.Remove(path)
}

// errNotRegular: the path is not a regular file.
var errNotRegular = errors.New("not a regular file")

// readRegular reads path only if it is a regular file (follow: after
// symlinks, as for a resolv.conf another tool may link; else the path
// itself), so a FIFO or device never blocks or feeds a read.
func readRegular(path string, follow bool) ([]byte, error) {
	stat := os.Lstat
	if follow {
		stat = os.Stat
	}
	fi, err := stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %w (%v)", path, errNotRegular, fi.Mode().Type())
	}
	return os.ReadFile(path)
}
