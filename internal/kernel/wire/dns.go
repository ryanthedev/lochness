package wire

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// MagicDNS limits (DNSConfig.Validate).
const (
	MaxDNSNameLen      = 253 // bytes of a name without the trailing dot
	MaxDNSLabelLen     = 63
	MaxDNSRecords      = MaxPeers + 1 // the node itself and every peer
	MaxSearchDomains   = 8
	MaxUpstreams       = 8
	MaxAddressesPerRec = MaxAddresses
)

// DNSConfig is a node's MagicDNS configuration, carried by every netmap
// of a server with MagicDNS on (absent: off). The node answers queries
// sent to ServiceAddr (an IPv4 address the server chose, never a fixed
// one) for the names in Records and forwards other names upstream.
type DNSConfig struct {
	Suffix      string     `json:"suffix"`       // the tailnet's domain, e.g. lochness.internal
	ServiceAddr netip.Addr `json:"service_addr"` // where the node's resolver answers
	// Records maps a name under Suffix (lowercase, no trailing dot) to its
	// addresses: the node itself and the peers it sees.
	Records       map[string][]netip.Addr `json:"records,omitempty"`
	SearchDomains []string                `json:"search_domains,omitempty"`
	Upstreams     []netip.Addr            `json:"upstreams,omitempty"` // empty = the host's resolvers
}

// Validate checks c's limits: Suffix a DNS name (CheckDNSName),
// ServiceAddr a specified IPv4 address, at most MaxDNSRecords records,
// each a DNS name under Suffix with 1 to MaxAddressesPerRec valid
// addresses, at most MaxSearchDomains DNS names and MaxUpstreams valid
// upstream addresses. The names become OS resolver files and lines, so
// nothing but [a-z0-9-] labels passes.
func (c *DNSConfig) Validate() error {
	if err := CheckDNSName(c.Suffix); err != nil {
		return fmt.Errorf("suffix: %w", err)
	}
	if !c.ServiceAddr.Is4() || c.ServiceAddr.IsUnspecified() {
		return fmt.Errorf("service address %v is not a specified IPv4 address", c.ServiceAddr)
	}
	if len(c.Records) > MaxDNSRecords {
		return fmt.Errorf("%d records, at most %d allowed", len(c.Records), MaxDNSRecords)
	}
	for name, as := range c.Records {
		if err := CheckDNSName(name); err != nil {
			return fmt.Errorf("record: %w", err)
		}
		if !strings.HasSuffix(name, "."+c.Suffix) {
			return fmt.Errorf("record %s is not under %s", name, c.Suffix)
		}
		if len(as) == 0 || len(as) > MaxAddressesPerRec {
			return fmt.Errorf("record %s: %d addresses, 1 to %d allowed", name, len(as), MaxAddressesPerRec)
		}
		for _, a := range as {
			if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
				return fmt.Errorf("record %s: invalid address (or an IPv4-mapped IPv6 one)", name)
			}
		}
	}
	if len(c.SearchDomains) > MaxSearchDomains {
		return fmt.Errorf("%d search domains, at most %d allowed", len(c.SearchDomains), MaxSearchDomains)
	}
	for _, d := range c.SearchDomains {
		if err := CheckDNSName(d); err != nil {
			return fmt.Errorf("search domain: %w", err)
		}
	}
	if len(c.Upstreams) > MaxUpstreams {
		return fmt.Errorf("%d upstreams, at most %d allowed", len(c.Upstreams), MaxUpstreams)
	}
	for _, a := range c.Upstreams {
		if !a.IsValid() || a.IsUnspecified() || a.Zone() != "" || a.Is4In6() {
			return errors.New("upstreams: invalid address (or an IPv4-mapped IPv6 one)")
		}
		// The resolver itself, or a tailnet name's address, would loop
		// queries back into the tailnet.
		if a == c.ServiceAddr || c.recordsHold(a) {
			return fmt.Errorf("upstream %v is the service address or a tailnet address", a)
		}
	}
	return nil
}

// recordsHold reports whether a is one of the records' addresses.
func (c *DNSConfig) recordsHold(a netip.Addr) bool {
	for _, as := range c.Records {
		if slices.Contains(as, a) {
			return true
		}
	}
	return false
}

// CheckDNSName requires a lowercase DNS name without the trailing dot: 1
// to MaxDNSNameLen bytes of dot-separated labels of 1 to MaxDNSLabelLen
// bytes from [a-z0-9-], none starting or ending with '-'. Errors quote at
// most the first 64 bytes.
func CheckDNSName(s string) error {
	if s == "" || len(s) > MaxDNSNameLen {
		return fmt.Errorf("DNS name %.64q is %d bytes, 1 to %d allowed", s, len(s), MaxDNSNameLen)
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > MaxDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("DNS name %.64q has an empty, over-long or hyphen-edged label", s)
		}
		for i := range len(label) {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("DNS name %.64q has a character outside [a-z0-9-.]", s)
			}
		}
	}
	return nil
}
