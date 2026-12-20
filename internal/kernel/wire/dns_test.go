package wire

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func validDNS() *DNSConfig {
	return &DNSConfig{Suffix: "lochness.internal", ServiceAddr: netip.MustParseAddr("100.127.255.254"),
		Records:       map[string][]netip.Addr{"a.lochness.internal": {netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd00::1")}},
		SearchDomains: []string{"lochness.internal"}, Upstreams: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}
}

func TestDNSConfigValidate(t *testing.T) {
	if err := validDNS().Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	tooMany := func(n int) []string { return strings.Fields(strings.Repeat("a ", n)) }
	big := map[string][]netip.Addr{}
	for i := range MaxDNSRecords + 1 {
		big[string(rune('a'+i%26))+strings.Repeat("x", i/26%40)+"-"+itoa(i)+".lochness.internal"] = []netip.Addr{netip.MustParseAddr("100.64.0.1")}
	}
	for name, tc := range map[string]struct {
		edit func(c *DNSConfig)
		want string
	}{
		"bad suffix":       {func(c *DNSConfig) { c.Suffix = "Lochness" }, "suffix: DNS name"},
		"v6 service":       {func(c *DNSConfig) { c.ServiceAddr = netip.MustParseAddr("fd00::1") }, "not a specified IPv4"},
		"zero service":     {func(c *DNSConfig) { c.ServiceAddr = netip.Addr{} }, "not a specified IPv4"},
		"unspec service":   {func(c *DNSConfig) { c.ServiceAddr = netip.IPv4Unspecified() }, "not a specified IPv4"},
		"mapped service":   {func(c *DNSConfig) { c.ServiceAddr = netip.MustParseAddr("::ffff:1.2.3.4") }, "not a specified IPv4"},
		"too many records": {func(c *DNSConfig) { c.Records = big }, "records, at most"},
		"bad record name":  {func(c *DNSConfig) { c.Records = map[string][]netip.Addr{"a/b.lochness.internal": {pfx.Addr()}} }, "record: DNS name"},
		"record elsewhere": {func(c *DNSConfig) { c.Records = map[string][]netip.Addr{"a.example": {pfx.Addr()}} }, "is not under"},
		"suffix itself":    {func(c *DNSConfig) { c.Records = map[string][]netip.Addr{"lochness.internal": {pfx.Addr()}} }, "is not under"},
		"no addresses":     {func(c *DNSConfig) { c.Records = map[string][]netip.Addr{"a.lochness.internal": nil} }, "0 addresses"},
		"bad address":      {func(c *DNSConfig) { c.Records = map[string][]netip.Addr{"a.lochness.internal": {{}}} }, "invalid address"},
		"zoned address": {func(c *DNSConfig) {
			c.Records = map[string][]netip.Addr{"a.lochness.internal": {netip.MustParseAddr("fe80::1%en0")}}
		}, "invalid address"},
		"search count":  {func(c *DNSConfig) { c.SearchDomains = tooMany(MaxSearchDomains + 1) }, "search domains, at most"},
		"search name":   {func(c *DNSConfig) { c.SearchDomains = []string{"a\nnameserver 1.2.3.4"} }, "search domain: DNS name"},
		"upstreams":     {func(c *DNSConfig) { c.Upstreams = make([]netip.Addr, MaxUpstreams+1) }, "upstreams, at most"},
		"bad upstream":  {func(c *DNSConfig) { c.Upstreams = []netip.Addr{{}} }, "upstreams: invalid"},
		"unsp upstream": {func(c *DNSConfig) { c.Upstreams = []netip.Addr{netip.IPv6Unspecified()} }, "upstreams: invalid"},
		// Review M2: IPv4-mapped IPv6 hides an IPv4 address from the loop guards.
		"mapped record": {func(c *DNSConfig) {
			c.Records = map[string][]netip.Addr{"a.lochness.internal": {netip.MustParseAddr("::ffff:100.64.0.1")}}
		}, "IPv4-mapped"},
		"mapped upstream":  {func(c *DNSConfig) { c.Upstreams = []netip.Addr{netip.MustParseAddr("::ffff:100.127.255.254")} }, "IPv4-mapped"},
		"service upstream": {func(c *DNSConfig) { c.Upstreams = []netip.Addr{c.ServiceAddr} }, "is the service address or a tailnet address"},
		"tailnet upstream": {func(c *DNSConfig) { c.Upstreams = []netip.Addr{netip.MustParseAddr("fd00::1")} }, "is the service address or a tailnet address"},
	} {
		c := validDNS()
		tc.edit(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate = %v, want %q", name, err, tc.want)
		}
	}
}

func itoa(i int) string {
	var b []byte
	for {
		b = append([]byte{byte('0' + i%10)}, b...)
		if i /= 10; i == 0 {
			return string(b)
		}
	}
}

func TestCheckDNSName(t *testing.T) {
	for _, ok := range []string{"a", "lochness.internal", "node-2.lochness.internal", "123.x", strings.Repeat("a", 63) + ".b"} {
		if err := CheckDNSName(ok); err != nil {
			t.Errorf("CheckDNSName(%q) = %v", ok, err)
		}
	}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 4) // 256 bytes
	for _, bad := range []string{"", "a.", ".a", "a..b", "-a", "a-", "A", "a_b", "a/b", "..", "a\n", strings.Repeat("a", 64), long[:254]} {
		if err := CheckDNSName(bad); err == nil {
			t.Errorf("CheckDNSName(%q) accepted", bad)
		}
	}
}

func TestMapResponseDNS(t *testing.T) {
	r := MapResponse{Self: validNode(), DNS: validDNS()}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out MapResponse
	if err := json.Unmarshal(b, &out); err != nil || out.DNS == nil || out.DNS.Suffix != r.DNS.Suffix || out.DNS.ServiceAddr != r.DNS.ServiceAddr ||
		len(out.DNS.Records) != 1 || len(out.DNS.Records["a.lochness.internal"]) != 2 || out.DNS.SearchDomains[0] != "lochness.internal" || out.DNS.Upstreams[0] != r.DNS.Upstreams[0] {
		t.Fatalf("round trip: %v, %+v", err, out.DNS)
	}
	r.DNS.Suffix = ""
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "map response: DNS: suffix") {
		t.Fatalf("bad DNS accepted: %v", err)
	}
	if err := (MapResponse{KeepAlive: true, DNS: validDNS()}).Validate(); err == nil {
		t.Fatal("keepalive with DNS accepted")
	}
	if b, _ := json.Marshal(MapResponse{Self: validNode()}); strings.Contains(string(b), `"dns"`) {
		t.Fatalf("nil DNS encoded: %s", b)
	}
}
