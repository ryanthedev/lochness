package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func validLinkNode() LinkNode {
	return LinkNode{Name: "nas", NodeKey: nodeKey(1), DiscoKey: keys.DiscoPublicFromRaw32([32]byte{2}),
		Addr: netip.MustParseAddr("fd12:3456:789a::6440:1"), Endpoints: []netip.AddrPort{ep}, Online: true}
}

// feedMsg is m as message seq of epoch 7.
func feedMsg(seq uint64, m LinkMsg) LinkMsg {
	m.V, m.Epoch, m.Seq = LinkVersion, 7, seq
	return m
}

// chunk is a Chunk of nodes, each given RID i+1.
func chunk(nodes ...LinkNode) LinkMsg {
	for i := range nodes {
		nodes[i].RID = uint64(i + 1)
	}
	return feedMsg(2, LinkMsg{Chunk: &LinkChunk{Nodes: nodes}})
}

func TestP7_3_LinkMsgValidate(t *testing.T) {
	mod := func(f func(*LinkNode)) LinkMsg {
		n := validLinkNode()
		f(&n)
		return chunk(n)
	}
	up := validLinkNode()
	up.RID = 9
	ok := []LinkMsg{chunk(validLinkNode()), feedMsg(1, LinkMsg{Begin: &LinkBegin{}}), feedMsg(1, LinkMsg{Begin: &LinkBegin{Count: MaxLinkNodes}}),
		feedMsg(3, LinkMsg{End: true}), feedMsg(4, LinkMsg{Upsert: &up}), feedMsg(5, LinkMsg{Remove: 9}), feedMsg(6, LinkMsg{KeepAlive: true}),
		{V: LinkVersion, Unlink: true}, {V: LinkVersion, Refused: "unsupported link version"},
		mod(func(n *LinkNode) { n.Endpoints = nil; n.Name = "" })}
	for i, m := range ok {
		if err := m.Validate(); err != nil {
			t.Errorf("ok[%d]: %v", i, err)
		}
	}
	tooMany := make([]LinkNode, MaxLinkChunk+1)
	for i := range tooMany {
		tooMany[i] = validLinkNode()
	}
	eps := make([]netip.AddrPort, MaxLinkEndpoints+1)
	for i := range eps {
		eps[i] = ep
	}
	noRID := validLinkNode()
	badUp := up
	badUp.Addr = netip.Addr{}
	bad := map[string]LinkMsg{
		"version 1":       {V: 1, Unlink: true},
		"none":            feedMsg(1, LinkMsg{}),
		"two kinds":       feedMsg(1, LinkMsg{KeepAlive: true, End: true}),
		"unlink+kind":     {V: LinkVersion, Unlink: true, Remove: 1},
		"zero epoch":      {V: LinkVersion, Seq: 1, KeepAlive: true},
		"zero seq":        {V: LinkVersion, Epoch: 1, KeepAlive: true},
		"negative count":  feedMsg(1, LinkMsg{Begin: &LinkBegin{Count: -1}}),
		"count":           feedMsg(1, LinkMsg{Begin: &LinkBegin{Count: MaxLinkNodes + 1}}),
		"empty chunk":     feedMsg(1, LinkMsg{Chunk: &LinkChunk{}}),
		"big chunk":       chunk(tooMany...),
		"chunk no rid":    feedMsg(1, LinkMsg{Chunk: &LinkChunk{Nodes: []LinkNode{noRID}}}),
		"upsert no rid":   feedMsg(1, LinkMsg{Upsert: &noRID}),
		"upsert invalid":  feedMsg(1, LinkMsg{Upsert: &badUp}),
		"refusal control": {V: LinkVersion, Refused: "a\nb"},
		"long refusal":    {V: LinkVersion, Refused: strings.Repeat("a", MaxLinkRefusal+1)},
		"zero node key":   mod(func(n *LinkNode) { n.NodeKey = keys.NodePublic{} }),
		"zero disco key":  mod(func(n *LinkNode) { n.DiscoKey = keys.DiscoPublic{} }),
		"ipv4":            mod(func(n *LinkNode) { n.Addr = netip.MustParseAddr("100.64.0.1") }),
		"4in6":            mod(func(n *LinkNode) { n.Addr = netip.MustParseAddr("::ffff:100.64.0.1") }),
		"zone":            mod(func(n *LinkNode) { n.Addr = netip.MustParseAddr("fd00::1%eth0") }),
		"no address":      mod(func(n *LinkNode) { n.Addr = netip.Addr{} }),
		"endpoints":       mod(func(n *LinkNode) { n.Endpoints = eps }),
		"bad endpoint":    mod(func(n *LinkNode) { n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:0")} }),
		"long name":       mod(func(n *LinkNode) { n.Name = strings.Repeat("a", MaxDNSLabelLen+1) }),
		"control char":    mod(func(n *LinkNode) { n.Name = "a\nb" }),
	}
	for name, m := range bad {
		if err := m.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (LinkMsg{V: 1, Unlink: true}).Validate(); err == nil || !strings.Contains(err.Error(), "version 1, want 2") {
		t.Errorf("a version 1 frame: %v", err)
	}
}

// A feed request lists at most MaxLinkVersions versions.
func TestP7_3_LinkFeedRequest(t *testing.T) {
	r := LinkFeedRequest{Versions: []int{LinkVersion}}
	if r.Validate() != nil || !r.Speaks(LinkVersion) || (LinkFeedRequest{}).Speaks(LinkVersion) {
		t.Fatal("versions")
	}
	if (LinkFeedRequest{Versions: make([]int, MaxLinkVersions+1)}).Validate() == nil {
		t.Fatal("too many versions accepted")
	}
}

func TestP7_1_LinkMsgRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := chunk(validLinkNode())
	if err := WriteLinkMsg(&buf, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadLinkMsg(&buf)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(in)
	b, _ := json.Marshal(out)
	if !bytes.Equal(a, b) {
		t.Fatalf("round trip:\n in %s\nout %s", a, b)
	}
}

// fullChunk is a chunk of MaxLinkChunk nodes with every field at its
// limit.
func fullChunk() LinkMsg {
	n := validLinkNode()
	n.Name = strings.Repeat("a", MaxDNSLabelLen)
	n.Addr = netip.MustParseAddr("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	n.Endpoints = make([]netip.AddrPort, MaxLinkEndpoints)
	for i := range n.Endpoints {
		n.Endpoints[i] = netip.MustParseAddrPort("[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535")
	}
	nodes := make([]LinkNode, MaxLinkChunk)
	for i := range nodes {
		nodes[i] = n
	}
	m := chunk(nodes...)
	for i := range m.Chunk.Nodes {
		m.Chunk.Nodes[i].RID = math.MaxUint64 - uint64(i)
	}
	m.Epoch, m.Seq = math.MaxUint64, math.MaxUint64
	return m
}

// A full chunk, every field at its limit, fits one frame.
func TestP7_3_FullChunkFitsAFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteLinkMsg(&buf, fullChunk()); err != nil {
		t.Fatal(err)
	}
	t.Logf("a full chunk is %d bytes (frame cap %d)", buf.Len(), MaxLinkFrame)
	if _, err := ReadLinkMsg(&buf); err != nil {
		t.Fatal(err)
	}
}

func TestP7_1_LinkFrameLimits(t *testing.T) {
	// Oversized: refused from the length alone, before any body byte.
	hdr := binary.BigEndian.AppendUint32(nil, MaxLinkFrame+1)
	if _, err := ReadLinkMsg(bytes.NewReader(hdr)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized frame: %v", err)
	}
	if _, err := ReadLinkMsg(bytes.NewReader(frame(`{"v":2}`))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("invalid frame: %v", err)
	}
	if err := WriteLinkMsg(io.Discard, LinkMsg{V: LinkVersion, Refused: strings.Repeat("a", MaxLinkFrame)}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized write: %v", err)
	}
	// The request.
	var buf bytes.Buffer
	if err := WriteLinkRequest(&buf, RouteLinkFeed, nil); err != nil {
		t.Fatal(err)
	}
	if req, err := ReadLinkRequest(&buf); err != nil || req.Route != RouteLinkFeed || req.V != Version {
		t.Fatalf("request: %+v %v", req, err)
	}
	if _, err := ReadLinkRequest(bytes.NewReader(binary.BigEndian.AppendUint32(nil, MaxLinkRequestSize+1))); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized request: %v", err)
	}
	if err := WriteLinkRequest(io.Discard, strings.Repeat("r", MaxLinkRequestSize), nil); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized request write: %v", err)
	}
	// A frame that does not marshal.
	if err := writeFrame(io.Discard, 10, "x", math.NaN()); err == nil || !strings.Contains(err.Error(), "encoding x envelope") {
		t.Fatalf("NaN frame: %v", err)
	}
}

// FuzzReadLinkMsg feeds arbitrary bytes to the link frame decoder a
// server runs on every frame its linked peer sends: it must never panic,
// and anything it accepts must pass Validate and re-encode.
func FuzzReadLinkMsg(f *testing.F) {
	var ok bytes.Buffer
	WriteLinkMsg(&ok, chunk(validLinkNode()))
	up := validLinkNode()
	up.RID = 3
	var upsert bytes.Buffer
	WriteLinkMsg(&upsert, feedMsg(4, LinkMsg{Upsert: &up}))
	for _, s := range [][]byte{ok.Bytes(), upsert.Bytes(), frame(`{"v":2,"epoch":1,"seq":1,"keep_alive":true}`), frame(`{"v":2,"unlink":true}`),
		frame(`{"v":2,"epoch":1,"seq":1,"begin":{"count":3}}`), frame(`{"v":2,"epoch":1,"seq":5,"end":true}`), frame(`{"v":2,"epoch":1,"seq":2,"remove":9}`),
		frame(`{"v":2,"refused":"unsupported link version"}`), frame(`{"v":1,"snapshot":{"nodes":[]}}`),
		frame(`{"v":2,"epoch":1,"seq":2,"chunk":{"nodes":[{"rid":1,"addr":"::ffff:1.2.3.4"}]}}`), frame(`{"v":2,"chunk":null}`),
		frame(`{"v":2,"epoch":1,"seq":1,"chunk":{"nodes":[{},{}]},"chunk":null,"keep_alive":true}`),
		frame(`{"v":2,"epoch":1,"seq":1,"\u0063hunk":null,"Keep_Alive":true}`), frame(`[[[[[[[1]]]]]]]`), {0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ReadLinkMsg(bytes.NewReader(b))
		if err != nil {
			return
		}
		if err := m.Validate(); err != nil {
			t.Fatalf("accepted an invalid frame: %v", err)
		}
		if err := WriteLinkMsg(&bytes.Buffer{}, m); err != nil {
			t.Fatalf("accepted frame does not re-encode: %v", err)
		}
	})
}

// PeerText drops Unicode format characters (a bidi override can make a
// log line read otherwise), which checkText lets through.
func TestP7_3_PeerText(t *testing.T) {
	in := "ok \u202ereversed\u200b é"
	if err := checkText("x", in, 100); err != nil {
		t.Fatal(err)
	}
	if got := PeerText(in); got != "ok reversed é" {
		t.Fatalf("PeerText = %q", got)
	}
}
