package wire

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Link relay forwarding (plan 7 Phase 4). A server carries DERP packets
// for its linked peer's nodes on a link channel connection of its own:
// the sending side dials, sends one Request envelope with RouteLinkRelay
// and a LinkFeedRequest body (the link's incarnation; Versions lists the
// relay frame versions it speaks, LinkRelayVersion), then writes
// LinkRelayFrames until either side closes. The responder writes
// nothing but KeepAlive frames, answering the dialer's (at most one a
// second, however many arrive; so a dead peer is found by either side's
// idle timeout); the dialer never answers a keepalive. The responder has
// no answer to a refused request: it closes.
//
// A frame is binary, not JSON (there may be thousands a second): a kind
// byte, a 4-byte big-endian body length, then the body. A packet's body
// is the destination node key (32 bytes), the source node key (32 bytes)
// and the DERP payload (at most MaxRelayPayload bytes); a keepalive's
// body is empty. Any other kind or length is malformed.
const (
	RouteLinkRelay = "relay" // LinkFeedRequest (Versions: relay versions); answered by KeepAlive frames only

	// LinkRelayVersion is the relay frame version a dialer lists in its
	// request's Versions.
	LinkRelayVersion = 1
	// MaxRelayPayload is the largest DERP payload a frame carries:
	// derp.MaxPacketSize (derprelay checks the two agree).
	MaxRelayPayload = 64 << 10

	relayPacket    = 1
	relayKeepAlive = 2
	relayHeader    = 5  // kind and length
	relayKeys      = 64 // dst and src
	// MaxRelayFrame bounds one frame on the wire: header, keys and the
	// largest payload.
	MaxRelayFrame = relayHeader + relayKeys + MaxRelayPayload
)

// LinkRelayFrame is one relay frame: a KeepAlive, or a packet from Src
// to Dst. Payload aliases the reader's buffer (ReadLinkRelayFrame).
type LinkRelayFrame struct {
	KeepAlive bool
	Dst, Src  keys.NodePublic
	Payload   []byte
}

// AppendLinkRelayFrame appends f's encoding to b. A payload over
// MaxRelayPayload is the caller's bug: the frame is refused with
// ErrTooLarge and b is returned as it was.
func AppendLinkRelayFrame(b []byte, f LinkRelayFrame) ([]byte, error) {
	if f.KeepAlive {
		return append(b, relayKeepAlive, 0, 0, 0, 0), nil
	}
	if len(f.Payload) > MaxRelayPayload {
		return b, fmt.Errorf("%w: a %d-byte relay payload, at most %d allowed", ErrTooLarge, len(f.Payload), MaxRelayPayload)
	}
	b = append(b, relayPacket)
	b = binary.BigEndian.AppendUint32(b, uint32(relayKeys+len(f.Payload)))
	d, s := f.Dst.Raw32(), f.Src.Raw32()
	b = append(b, d[:]...)
	b = append(b, s[:]...)
	return append(b, f.Payload...), nil
}

// ReadLinkRelayFrame reads one frame from r into buf (at least
// MaxRelayFrame - 5 bytes long; the payload returned aliases it, valid
// until the next read). A length that does not fit the kind is refused
// before the body is read (ErrMalformed; ErrTooLarge over the largest
// packet), and so is an unknown kind. A clean EOF before the frame is
// io.EOF; one inside it io.ErrUnexpectedEOF.
func ReadLinkRelayFrame(r io.Reader, buf []byte) (LinkRelayFrame, error) {
	var h [relayHeader]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return LinkRelayFrame{}, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	switch {
	case h[0] == relayKeepAlive && n == 0:
		return LinkRelayFrame{KeepAlive: true}, nil
	case h[0] == relayKeepAlive:
		return LinkRelayFrame{}, fmt.Errorf("%w: a relay keepalive with a %d-byte body", ErrMalformed, n)
	case h[0] != relayPacket:
		return LinkRelayFrame{}, fmt.Errorf("%w: relay frame kind %d", ErrMalformed, h[0])
	case n < relayKeys:
		return LinkRelayFrame{}, fmt.Errorf("%w: a relay packet with a %d-byte body, at least %d needed", ErrMalformed, n, relayKeys)
	case n > relayKeys+MaxRelayPayload:
		return LinkRelayFrame{}, fmt.Errorf("%w: a relay packet with a %d-byte body, at most %d allowed", ErrTooLarge, n, relayKeys+MaxRelayPayload)
	}
	body := buf[:n]
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return LinkRelayFrame{}, err
	}
	return LinkRelayFrame{Dst: keys.NodePublicFromRaw32([32]byte(body[:32])), Src: keys.NodePublicFromRaw32([32]byte(body[32:64])), Payload: body[64:]}, nil
}
