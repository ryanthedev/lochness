package wire

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func validRule() FilterRule {
	return FilterRule{SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		Dsts: []NetPortRange{{Net: pfx, Ports: PortRange{First: 22, Last: 22}}}, Proto: []int{6}}
}

// A netmap's packet filter round-trips through JSON, and every rule is
// checked against the limits: sources, destinations, port order and
// protocol numbers. A keepalive carries no filter.
func TestP3_DW_3_1_PacketFilterValidate(t *testing.T) {
	nm := MapResponse{Self: validNode(), PacketFilter: []FilterRule{validRule(), {SrcPrefixes: []netip.Prefix{netip.MustParsePrefix("::/0")},
		Dsts: []NetPortRange{{Net: pfx, Ports: PortRange{First: 0, Last: 65535}}}}}}
	if err := nm.Validate(); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(nm)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"packet_filter":[{"src_prefixes":["100.64.0.2/32"],"dsts":[{"net":"100.64.0.1/32","ports":{"first":22,"last":22}}],"proto":[6]}`) {
		t.Fatalf("JSON %s", data)
	}
	var back MapResponse
	if err := json.Unmarshal(data, &back); err != nil || !sameFilter(back.PacketFilter, nm.PacketFilter) {
		t.Fatalf("round trip: %v %+v", err, back.PacketFilter)
	}
	bad := map[string]func(*FilterRule){
		"no sources":       func(f *FilterRule) { f.SrcPrefixes = nil },
		"invalid source":   func(f *FilterRule) { f.SrcPrefixes = []netip.Prefix{{}} },
		"too many sources": func(f *FilterRule) { f.SrcPrefixes = make([]netip.Prefix, MaxFilterSrcPrefixes+1) },
		"no destinations":  func(f *FilterRule) { f.Dsts = nil },
		"too many dsts":    func(f *FilterRule) { f.Dsts = make([]NetPortRange, MaxFilterDsts+1) },
		"invalid dst":      func(f *FilterRule) { f.Dsts[0].Net = netip.Prefix{} },
		"reversed ports":   func(f *FilterRule) { f.Dsts[0].Ports = PortRange{First: 9, Last: 8} },
		"too many protos":  func(f *FilterRule) { f.Proto = make([]int, MaxFilterProtos+1) },
		"negative proto":   func(f *FilterRule) { f.Proto = []int{-1} },
		"proto over 255":   func(f *FilterRule) { f.Proto = []int{256} },
	}
	for name, mod := range bad {
		f := validRule()
		mod(&f)
		err := (MapResponse{Self: validNode(), PacketFilter: []FilterRule{validRule(), f}}).Validate()
		if err == nil || !strings.Contains(err.Error(), "packet filter rule 1: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	at := validRule()
	at.Proto = make([]int, MaxFilterProtos)
	if err := at.Validate(); err != nil {
		t.Errorf("MaxFilterProtos protocols: %v", err)
	}
	if err := (MapResponse{Self: validNode(), PacketFilter: make([]FilterRule, MaxFilterRules+1)}).Validate(); err == nil ||
		!strings.Contains(err.Error(), "1025 packet filter rules") {
		t.Errorf("too many rules: %v", err)
	}
	if err := (MapResponse{KeepAlive: true, PacketFilter: []FilterRule{validRule()}}).Validate(); err == nil {
		t.Error("keepalive with a packet filter accepted")
	}
}

// sameFilter compares filter rule lists by content.
func sameFilter(a, b []FilterRule) bool {
	return slices.EqualFunc(a, b, func(x, y FilterRule) bool {
		return slices.Equal(x.SrcPrefixes, y.SrcPrefixes) && slices.Equal(x.Dsts, y.Dsts) && slices.Equal(x.Proto, y.Proto)
	})
}

// The netmap-wide destination budget: rules that each pass their own
// limit are refused together when their destinations add up to more
// than MaxNetmapFilterDsts; exactly the budget passes.
func TestNetmapFilterDstBudget(t *testing.T) {
	rule := func(n int) FilterRule {
		f := validRule()
		f.Dsts = slices.Repeat(f.Dsts, n)
		return f
	}
	half := MaxNetmapFilterDsts / 2
	at := MapResponse{Self: validNode(), PacketFilter: []FilterRule{rule(half), rule(MaxNetmapFilterDsts - half)}}
	if err := at.Validate(); err != nil {
		t.Fatalf("at the budget: %v", err)
	}
	over := MapResponse{Self: validNode(), PacketFilter: []FilterRule{rule(half), rule(MaxNetmapFilterDsts - half), rule(1)}}
	if err := over.Validate(); err == nil || !strings.Contains(err.Error(), "16385 packet filter destinations in all, at most 16384 allowed") {
		t.Fatalf("over the budget: %v", err)
	}
}

// Ruling on plan 3 row 103: the netmap-wide source budget, like the
// destination one: rules that each pass their own limit are refused
// together when their source prefixes add up to more than
// MaxNetmapFilterSrcs; exactly the budget passes.
func TestP3P6F_4_NetmapFilterSrcBudget(t *testing.T) {
	rule := func(n int) FilterRule {
		f := validRule()
		f.SrcPrefixes = slices.Repeat(f.SrcPrefixes[:1], n)
		return f
	}
	half := MaxNetmapFilterSrcs / 2
	at := MapResponse{Self: validNode(), PacketFilter: []FilterRule{rule(half), rule(MaxNetmapFilterSrcs - half)}}
	if err := at.Validate(); err != nil {
		t.Fatalf("at the budget: %v", err)
	}
	over := MapResponse{Self: validNode(), PacketFilter: []FilterRule{rule(half), rule(MaxNetmapFilterSrcs - half), rule(1)}}
	if err := over.Validate(); err == nil || !strings.Contains(err.Error(), "16385 packet filter source prefixes in all, at most 16384 allowed") {
		t.Fatalf("over the budget: %v", err)
	}
}
