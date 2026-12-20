package cli

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// pool reads the whole stored pool of the state's store.
func (h *harness) pool(t *testing.T, dir string) core.Pool {
	t.Helper()
	var p core.Pool
	err := h.stores.stores[filepath.Join(dir, DBFile)].View(t.Context(), func(tx core.Tx) (err error) {
		p, err = tx.Pool()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// DW-5.6: init stores the MagicDNS address (the pool's top host by
// default, the one given otherwise, none for a /30 with one stderr line)
// and the suffix, and prints them.
func TestP3_DW_5_6_InitDNSFlags(t *testing.T) {
	for _, c := range []struct {
		args         []string
		addr, suffix string
		errOut       string
	}{
		{nil, "100.127.255.254", "lochness.internal", ""},
		{[]string{"--ipv4-pool", "10.213.0.0/16"}, "10.213.255.254", "lochness.internal", ""},
		{[]string{"--ipv4-pool", "10.0.0.0/29"}, "10.0.0.6", "lochness.internal", ""},
		{[]string{"--ipv4-pool", "10.0.0.0/30"}, "", "lochness.internal", "lochness-server: MagicDNS is off: a /30 pool has no host address to spare; init with --dns-addr ADDR"},
		{[]string{"--ipv4-pool", "10.0.0.0/30", "--dns-addr", "10.0.0.2"}, "10.0.0.2", "lochness.internal", ""},
		{[]string{"--dns-addr", "100.100.100.100", "--dns-suffix", "corp.example"}, "100.100.100.100", "corp.example", ""},
		{[]string{"--ipv4-pool", "8.8.0.0/16"}, "8.8.255.254", "lochness.internal", "lochness-server: warning: IPv4 pool 8.8.0.0/16 is public internet address space"},
	} {
		h := newHarness()
		dir := filepath.Join(t.TempDir(), "state")
		code, out, errOut := h.run(append([]string{"init", "--state", dir}, c.args...)...)
		if code != 0 || (c.errOut == "") != (errOut == "") || !strings.Contains(errOut, c.errOut) || strings.Count(errOut, "\n") > 1 {
			t.Fatalf("%v: exit %d, stderr %q", c.args, code, errOut)
		}
		p := h.pool(t, dir)
		want := "MagicDNS off"
		if c.addr != "" {
			want = "MagicDNS at " + c.addr + " for " + c.suffix
			if p.DNSAddr != netip.MustParseAddr(c.addr) {
				t.Errorf("%v: stored %v", c.args, p.DNSAddr)
			}
		} else if p.DNSAddr.IsValid() || !p.DNSOff {
			t.Errorf("%v: stored %+v", c.args, p)
		}
		if p.DNSSuffix != c.suffix || !strings.HasSuffix(out, want+"\n") {
			t.Errorf("%v: suffix %q, stdout %q, want %q", c.args, p.DNSSuffix, out, want)
		}
	}
}

// DW-5.6, DW-5.7: refused --dns-addr, --dns-suffix and special-purpose
// pools are usage errors (exit 2) naming the problem, before anything is
// created.
func TestP3_DW_5_6_InitRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"IPv6":         {[]string{"--dns-addr", "fd00::53"}, "--dns-addr: DNS address fd00::53 is not an IPv4 address"},
		"unspecified":  {[]string{"--dns-addr", "0.0.0.0"}, "--dns-addr: DNS address 0.0.0.0 is unspecified"},
		"special":      {[]string{"--dns-addr", "127.0.0.53"}, "--dns-addr: DNS address 127.0.0.53 is in 127.0.0.0/8 (loopback)"},
		"network":      {[]string{"--ipv4-pool", "10.0.0.0/24", "--dns-addr", "10.0.0.0"}, "is the network address of pool 10.0.0.0/24"},
		"broadcast":    {[]string{"--ipv4-pool", "10.0.0.0/24", "--dns-addr", "10.0.0.255"}, "is the broadcast address of pool 10.0.0.0/24"},
		"unparsable":   {[]string{"--dns-addr", "junk"}, `invalid value "junk" for flag -dns-addr`},
		"bad suffix":   {[]string{"--dns-suffix", "Bad_Name"}, "--dns-suffix: DNS name"},
		"empty suffix": {[]string{"--dns-suffix", ""}, "--dns-suffix: DNS name"},
		// DW-5.7: special-purpose pools.
		"this network": {[]string{"--ipv4-pool", "0.0.0.0/8"}, "--ipv4-pool: IPv4 pool 0.0.0.0/8 overlaps 0.0.0.0/8 (this network)"},
		"loopback":     {[]string{"--ipv4-pool", "127.0.0.0/8"}, "overlaps 127.0.0.0/8 (loopback)"},
		"link-local":   {[]string{"--ipv4-pool", "169.254.0.0/16"}, "overlaps 169.254.0.0/16 (link-local)"},
		"multicast":    {[]string{"--ipv4-pool", "224.0.0.0/8"}, "overlaps 224.0.0.0/4 (multicast)"},
		"reserved":     {[]string{"--ipv4-pool", "240.0.0.0/8"}, "overlaps 240.0.0.0/4 (reserved)"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness()
			dir := filepath.Join(t.TempDir(), "state")
			code, out, errOut := h.run(append([]string{"init", "--state", dir}, c.args...)...)
			if code != 2 || out != "" || !strings.Contains(errOut, c.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want %q", code, out, errOut, c.want)
			}
			if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused init left %s behind (%v)", dir, err)
			}
		})
	}
	// DW-5.7: the accepted ones.
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "10.213.0.0/16"} {
		h := newHarness()
		if code, _, errOut := h.run("init", "--state", filepath.Join(t.TempDir(), "s"), "--ipv4-pool", p); code != 0 || errOut != "" {
			t.Errorf("%s: exit %d, %q", p, code, errOut)
		}
	}
}

// DW-5.6, DW-5.7: serve completes an old store's MagicDNS settings and
// logs them; a stored pool that init would now refuse is only warned
// about, and serve keeps serving it.
func TestP3_DW_5_7_ServeOldStore(t *testing.T) {
	h := newHarness()
	dir := h.initState(t)
	old := core.Pool{IPv4: netip.MustParsePrefix("127.0.0.0/24"), IPv6: netip.MustParsePrefix("fd00:1::/48")}
	if err := h.stores.stores[filepath.Join(dir, DBFile)].Update(t.Context(), func(tx core.Tx) error { return tx.SetPool(old) }); err != nil {
		t.Fatal(err)
	}
	var addrs []netip.Prefix
	var dns *wire.DNSConfig
	h.deps.Serve = func(ctx context.Context, cfg ServeConfig) error {
		k, _, err := cfg.Core.CreatePreAuthKey(ctx, core.PreAuthKeyOptions{Expiry: time.Hour})
		if err != nil {
			return err
		}
		r, err := cfg.Core.Register(ctx, storetest.MachineKey(1), wire.RegisterRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1), AuthKey: k})
		if err != nil {
			return err
		}
		addrs = r.Addresses
		nm, err := cfg.Core.Map(ctx, storetest.MachineKey(1), wire.MapRequest{DiscoKey: testDisco, NodeKey: storetest.NodeKey(1)})
		dns = nm.DNS
		return err
	}
	code, _, errOut := h.run("serve", "--state", dir, "--listen", "127.0.0.1:0")
	if code != 0 || strings.Count(errOut, "warning: the stored pool is no longer accepted (IPv4 pool 127.0.0.0/24 overlaps 127.0.0.0/8 (loopback), which cannot carry an overlay)") != 1 ||
		!strings.Contains(errOut, "MagicDNS: stored suffix lochness.internal and service address 127.0.0.254 for pool 127.0.0.0/24") ||
		!strings.Contains(errOut, "MagicDNS at 127.0.0.254 for lochness.internal") {
		t.Fatalf("serve: exit %d, stderr %q", code, errOut)
	}
	if len(addrs) == 0 || addrs[0] != netip.MustParsePrefix("127.0.0.1/32") || dns == nil || dns.ServiceAddr != netip.MustParseAddr("127.0.0.254") {
		t.Fatalf("serve on the old pool: addresses %v, DNS %+v", addrs, dns)
	}
	// A store failure in the migration stops serve.
	h2 := newHarness()
	dir2 := h2.initState(t)
	h2.stores.broken = "Update"
	if code, _, errOut := h2.run("serve", "--state", dir2, "--listen", "127.0.0.1:0"); code != 1 || !strings.Contains(errOut, "MagicDNS settings") {
		t.Fatalf("serve on a broken store: exit %d, %q", code, errOut)
	}
}

// init --help names the MagicDNS flags.
func TestInitHelpShowsDNSFlags(t *testing.T) {
	code, out, _ := newHarness().run("init", "--help")
	if code != 0 || !strings.Contains(out, "-dns-addr ADDR") || !strings.Contains(out, "-dns-suffix NAME") || !strings.Contains(out, `(default "lochness.internal")`) {
		t.Fatalf("exit %d, %q", code, out)
	}
}
