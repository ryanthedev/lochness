package wire

import (
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// The link channel between two linked lochness servers (plan 7). A
// server dials its peer's URL with POST LinkPath, "Upgrade:
// LinkUpgradeProtocol", "Connection: Upgrade" and the base64 Noise msg1
// in HandshakeHeader, with its own server key as the static key and
// LinkPrologue (never NoisePrologue: a control handshake cannot complete
// here, nor a link handshake on ControlPath). The responder answers 101
// and msg2. Inside the transport the dialer sends one Request envelope
// (at most MaxLinkRequestSize bytes): RouteLinkAccept (linkinvite.go), or
// RouteLinkFeed with a LinkFeedRequest body, for which the responder
// streams LinkMsg frames (each at most MaxLinkFrame bytes) until either
// side closes. Framing is the envelope's: a 4-byte big-endian length,
// then JSON (unknown fields ignored).
//
// The feed (LinkVersion 2): a session starts with a snapshot of what the
// responder exports to the dialer (Begin, then Chunks of at most
// MaxLinkChunk nodes, then End; the importer swaps the whole set in at
// End), then carries Upsert (one node's whole state, latest wins) and
// Remove (by the node's RID) as nodes change, a fresh snapshot when many
// change at once, and KeepAlive when nothing does. Every one of these
// carries the session's Epoch (random, non-zero) and a Seq that starts at
// 1 and grows by exactly one per message: a gap, a regression or another
// epoch is a protocol error, and the importer closes and redials, which
// gets it a fresh snapshot. A RID names a node within one session only.
// Unlink (the responder removed the link, or the dialer holds a link the
// responder removed) and Refused (the responder refuses the feed, e.g. no
// common version) belong to no session and may come first.
const (
	LinkPath            = "/link"
	LinkUpgradeProtocol = "lochness-link/1"
	LinkPrologue        = "lochness link v1"
	// LinkVersion is the feed protocol version: what a dialer lists in
	// LinkFeedRequest.Versions and every LinkMsg carries. Version 1 (a
	// whole snapshot per change, plan 7 Phase 1 and 2) is not spoken any
	// more: a version 1 dialer gets one version 2 frame (Refused), which it
	// rejects as "version 2, want 1"; a version 1 responder's frames are
	// rejected here as "version 1, want 2".
	LinkVersion = 2

	RouteLinkFeed = "feed" // LinkFeedRequest; answered by a stream of LinkMsg

	MaxLinkRequestSize = 4 << 10 // bytes of the dialer's request envelope
	// MaxLinkFrame bounds one LinkMsg: a chunk of MaxLinkChunk nodes with
	// every field at its limit is 291 KB of JSON, and nothing needs more
	// (every byte a peer sends is read and parsed before it is refused).
	MaxLinkFrame     = 384 << 10
	MaxLinkNodes     = 1024 // nodes per snapshot
	MaxLinkChunk     = 256  // nodes per Chunk
	MaxLinkEndpoints = 16   // endpoints per LinkNode
	MaxLinkVersions  = 8    // versions a LinkFeedRequest lists
	MaxLinkRefusal   = 200  // bytes of a Refused text
)

// LinkMsg is one frame of a link feed: exactly one of Begin, Chunk, End,
// Upsert, Remove (a RID), KeepAlive, Unlink and Refused. All but Unlink
// and Refused carry the session's Epoch and the message's Seq.
type LinkMsg struct {
	V     int    `json:"v"`
	Epoch uint64 `json:"epoch,omitempty"`
	Seq   uint64 `json:"seq,omitempty"`

	Begin     *LinkBegin `json:"begin,omitempty"`
	Chunk     *LinkChunk `json:"chunk,omitempty"`
	End       bool       `json:"end,omitempty"`
	Upsert    *LinkNode  `json:"upsert,omitempty"`
	Remove    uint64     `json:"remove,omitempty"` // the RID of a node no longer exported
	KeepAlive bool       `json:"keep_alive,omitempty"`
	Unlink    bool       `json:"unlink,omitempty"`
	Refused   string     `json:"refused,omitempty"`
}

// LinkBegin starts a snapshot of Count nodes, sent in Chunks.
type LinkBegin struct {
	Count int `json:"count"`
}

// LinkChunk is part of a snapshot.
type LinkChunk struct {
	Nodes []LinkNode `json:"nodes"`
}

// LinkNode is one exported node as the exporting server describes it.
// The importer trusts none of it: Validate checks only the field limits,
// and the importer (server core) checks the rest against the link.
// There are deliberately no IPv4 address, routes, tags, IDs, home relay
// or expiry.
type LinkNode struct {
	// RID is the node's handle within one feed session (non-zero in a
	// Chunk or Upsert; never its node ID). A stored import holds none.
	RID       uint64           `json:"rid,omitempty"`
	Name      string           `json:"name"`
	NodeKey   keys.NodePublic  `json:"node_key"`
	DiscoKey  keys.DiscoPublic `json:"disco_key"`
	Addr      netip.Addr       `json:"addr"` // its overlay IPv6 address
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
	Online    bool             `json:"online,omitempty"`
}

// Validate checks a link frame's limits: the version, exactly one kind,
// a session's epoch and seq on all but Unlink and Refused, a count of at
// most MaxLinkNodes, a chunk of 1 to MaxLinkChunk nodes, and every node
// (with a RID) of a chunk or upsert.
func (m LinkMsg) Validate() error {
	if m.V != LinkVersion {
		return fmt.Errorf("wire: link: version %d, want %d (the peer runs another lochness version)", m.V, LinkVersion)
	}
	kinds := 0
	for _, set := range []bool{m.Begin != nil, m.Chunk != nil, m.End, m.Upsert != nil, m.Remove != 0, m.KeepAlive, m.Unlink, m.Refused != ""} {
		if set {
			kinds++
		}
	}
	switch {
	case kinds != 1:
		return fmt.Errorf("wire: link: %d kinds set, want exactly one", kinds)
	case m.Unlink:
		return nil
	case m.Refused != "":
		return checkText("refusal", m.Refused, MaxLinkRefusal)
	case m.Epoch == 0 || m.Seq == 0:
		return errors.New("wire: link: zero epoch or seq")
	case m.Begin != nil && (m.Begin.Count < 0 || m.Begin.Count > MaxLinkNodes):
		return fmt.Errorf("wire: link: snapshot of %d nodes, 0 to %d allowed", m.Begin.Count, MaxLinkNodes)
	case m.Chunk != nil && (len(m.Chunk.Nodes) == 0 || len(m.Chunk.Nodes) > MaxLinkChunk):
		return fmt.Errorf("wire: link: chunk of %d nodes, 1 to %d allowed", len(m.Chunk.Nodes), MaxLinkChunk)
	case m.Upsert != nil:
		if err := checkFeedNode(*m.Upsert); err != nil {
			return fmt.Errorf("wire: link: upsert: %w", err)
		}
	}
	if m.Chunk != nil {
		for i, n := range m.Chunk.Nodes {
			if err := checkFeedNode(n); err != nil {
				return fmt.Errorf("wire: link: node %d: %w", i, err)
			}
		}
	}
	return nil
}

// checkFeedNode checks a node of a chunk or upsert: Validate, and a RID.
func checkFeedNode(n LinkNode) error {
	if n.RID == 0 {
		return errors.New("zero rid")
	}
	return n.Validate()
}

// Validate checks a link node's field limits: a short printable name,
// non-zero keys, an IPv6 address (not IPv4-mapped, no zone) and at most
// MaxLinkEndpoints valid endpoints.
func (n LinkNode) Validate() error {
	switch {
	case n.NodeKey.IsZero():
		return errors.New("zero node key")
	case n.DiscoKey.IsZero():
		return errors.New("zero disco key")
	case !n.Addr.Is6() || n.Addr.Is4In6() || n.Addr.Zone() != "":
		return errors.New("address is not an IPv6 address")
	case len(n.Endpoints) > MaxLinkEndpoints:
		return fmt.Errorf("%d endpoints, at most %d allowed", len(n.Endpoints), MaxLinkEndpoints)
	}
	if err := checkText("name", n.Name, MaxDNSLabelLen); err != nil {
		return err
	}
	return checkEndpoints(n.Endpoints)
}

// WriteLinkRequest writes the dialer's request envelope for route with
// body (nil = none).
func WriteLinkRequest(w io.Writer, route string, body any) error {
	return writeFrame(w, MaxLinkRequestSize, route, envelope{V: Version, Route: route, Body: body})
}

// ReadLinkRequest reads the dialer's request envelope (at most
// MaxLinkRequestSize bytes) with ReadRequest's errors.
func ReadLinkRequest(r io.Reader) (Request, error) {
	var req Request
	err := readLinkFrame(r, MaxLinkRequestSize, nil, &req, func() error { return req.Validate() })
	return req, err
}

// WriteLinkMsg writes one link frame (refused, unwritten, above
// MaxLinkFrame bytes: ErrTooLarge).
func WriteLinkMsg(w io.Writer, m LinkMsg) error {
	return writeFrame(w, MaxLinkFrame, "link", m)
}

// ReadLinkMsg reads one link frame (at most MaxLinkFrame bytes, checked
// before the body is read; its JSON's shape is checked before it is
// decoded) and validates it, with ReadRequest's errors.
func ReadLinkMsg(r io.Reader) (LinkMsg, error) { return ReadLinkMsgAdmit(r, nil) }

// ReadLinkMsgAdmit is ReadLinkMsg with admit (nil = none) given the
// frame's length once it is known to be at most MaxLinkFrame, before any
// body byte is read: its error is returned as it is, and nothing more is
// read (a rate limit charges the frame there, before it costs a read and
// a decode).
func ReadLinkMsgAdmit(r io.Reader, admit func(n int) error) (LinkMsg, error) {
	var m LinkMsg
	err := readLinkFrame(r, MaxLinkFrame, admit, &m, func() error { return m.Validate() })
	return m, err
}
