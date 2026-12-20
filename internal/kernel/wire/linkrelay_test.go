package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func relayKey(b byte) keys.NodePublic { return keys.NodePublicFromRaw32([32]byte{b, 1, 2}) }

// A packet and a keepalive go through the encoder and back, the
// largest payload included; the payload aliases the reader's buffer.
func TestP7_4_RelayFrameRoundTrip(t *testing.T) {
	big := bytes.Repeat([]byte{7}, MaxRelayPayload)
	for _, f := range []LinkRelayFrame{{KeepAlive: true}, {Dst: relayKey(1), Src: relayKey(2), Payload: []byte("hi")},
		{Dst: relayKey(3), Src: relayKey(4)}, {Dst: relayKey(5), Src: relayKey(6), Payload: big}} {
		b, err := AppendLinkRelayFrame([]byte("x"), f)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, MaxRelayFrame)
		got, err := ReadLinkRelayFrame(bytes.NewReader(b[1:]), buf)
		if err != nil {
			t.Fatal(err)
		}
		if got.KeepAlive != f.KeepAlive || got.Dst != f.Dst || got.Src != f.Src || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("got %+v, want %+v", got, f)
		}
		if len(got.Payload) > 0 && &got.Payload[0] != &buf[64] {
			t.Fatal("the payload is not in the caller's buffer")
		}
	}
	if b, err := AppendLinkRelayFrame([]byte("x"), LinkRelayFrame{Payload: make([]byte, MaxRelayPayload+1)}); !errors.Is(err, ErrTooLarge) || string(b) != "x" {
		t.Fatalf("oversized payload: %q %v", b, err)
	}
}

// Every frame a peer could send that is not one of the two shapes is
// refused from its header, before its body is read.
func TestP7_4_RelayFrameRefused(t *testing.T) {
	hdr := func(kind byte, n uint32) []byte { return binary.BigEndian.AppendUint32([]byte{kind}, n) }
	for _, c := range []struct {
		name string
		in   []byte
		want error
	}{
		{"keepalive with a body", hdr(relayKeepAlive, 1), ErrMalformed},
		{"unknown kind", hdr(9, 0), ErrMalformed},
		{"kind zero", hdr(0, 64), ErrMalformed},
		{"packet shorter than its keys", hdr(relayPacket, 63), ErrMalformed},
		{"packet over the largest", hdr(relayPacket, relayKeys+MaxRelayPayload+1), ErrTooLarge},
		{"length near 4 GiB", hdr(relayPacket, 0xffffffff), ErrTooLarge},
		{"empty", nil, io.EOF},
		{"header cut", []byte{relayPacket, 0}, io.ErrUnexpectedEOF},
		{"body cut", append(hdr(relayPacket, 70), make([]byte, 10)...), io.ErrUnexpectedEOF},
		{"body missing", hdr(relayPacket, 70), io.ErrUnexpectedEOF},
	} {
		// The reader holds only the header (and what follows): a body read
		// for a refused length would be a different error.
		_, err := ReadLinkRelayFrame(bytes.NewReader(c.in), make([]byte, MaxRelayFrame))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// FuzzReadLinkRelayFrame feeds arbitrary bytes to the decoder a server
// runs on every relay frame its linked peer sends: it never panics, and
// whatever it accepts re-encodes to the bytes it read.
func FuzzReadLinkRelayFrame(f *testing.F) {
	pkt, _ := AppendLinkRelayFrame(nil, LinkRelayFrame{Dst: relayKey(1), Src: relayKey(2), Payload: []byte("payload")})
	ka, _ := AppendLinkRelayFrame(nil, LinkRelayFrame{KeepAlive: true})
	for _, s := range [][]byte{pkt, ka, append(ka, pkt...), {1, 0, 0, 0, 64}, {2, 0, 0, 0, 1, 0}, {3}, {1, 0xff, 0xff, 0xff, 0xff}} {
		f.Add(s)
	}
	buf := make([]byte, MaxRelayFrame)
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		fr, err := ReadLinkRelayFrame(r, buf)
		if err != nil {
			return
		}
		out, err := AppendLinkRelayFrame(nil, fr)
		if err != nil {
			t.Fatalf("accepted frame does not re-encode: %v", err)
		}
		if read := b[:len(b)-r.Len()]; !bytes.Equal(out, read) {
			t.Fatalf("re-encoded %x, read %x", out, read)
		}
	})
}
