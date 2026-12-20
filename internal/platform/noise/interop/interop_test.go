package interop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"

	flynn "github.com/flynn/noise"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/platform/noise"
)

// The same keys, prologue and ephemeral bytes as the main module's golden
// test (internal/platform/noise), so flynn/noise confirms those bytes.
const (
	goldenMsg1   = "c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252f2013c7cdad891db1120e2b342d59855b3d359842c949ea67d840134ade3882673037dccae8fe6f504c7ab292bdb8b23e30cbd25f500f1b4f3ee4814612a93d0"
	goldenFrame2 = "0030db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31ad0f95e3dcdd9bfeb4ce7af050c37fbb0"
	goldenHash   = "8dd4c10a6bf30f8b46b316fd4d75af2450cfa6198e0c9c9e00363c2bcb81ad2d"
	payloadSize  = 1 << 20
	maxPlaintext = noise.MaxMessageSize - 16
)

var prologue = []byte("lochness test v1")

func privKey(t *testing.T, b byte) key.MachinePrivate {
	t.Helper()
	var k key.MachinePrivate
	if err := k.UnmarshalText([]byte("privkey:" + strings.Repeat(hex.EncodeToString([]byte{b}), 32))); err != nil {
		t.Fatal(err)
	}
	return k
}

func fixedRand(b byte) io.Reader { return bytes.NewReader(bytes.Repeat([]byte{b}, 32)) }

func suite() flynn.CipherSuite {
	return flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2s)
}

func dhKey(k key.MachinePrivate) flynn.DHKey {
	return flynn.DHKey{Private: k.UntypedBytes(), Public: k.Public().UntypedBytes()}
}

func payload(t *testing.T) []byte {
	b := make([]byte, payloadSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFrame(w io.Writer, msg []byte) error {
	_, err := w.Write(binary.BigEndian.AppendUint16(nil, uint16(len(msg))))
	if err != nil {
		return err
	}
	_, err = w.Write(msg)
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// toFlynn has lochness c write data and flynn's cs decrypt it from raw,
// message by message, so every nonce from 0 up is checked.
func toFlynn(t *testing.T, c *noise.Conn, raw net.Conn, cs *flynn.CipherState, data []byte) {
	t.Helper()
	errc := make(chan error, 1)
	go func() { _, err := c.Write(data); errc <- err }()
	var got []byte
	msgs := 0
	for len(got) < len(data) {
		msg, err := readFrame(raw)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := cs.Decrypt(nil, nil, msg)
		if err != nil {
			t.Fatalf("flynn decrypt of message %d: %v", msgs, err)
		}
		got = append(got, pt...)
		msgs++
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) || msgs < 2 {
		t.Fatalf("lochness->flynn: %d bytes in %d messages, want the %d-byte payload in many", len(got), msgs, len(data))
	}
}

// fromFlynn has flynn's cs encrypt data in maximum-size messages onto raw
// and lochness c read it back.
func fromFlynn(t *testing.T, c *noise.Conn, raw net.Conn, cs *flynn.CipherState, data []byte) {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		for rest := data; len(rest) > 0; {
			chunk := rest[:min(len(rest), maxPlaintext)]
			rest = rest[len(chunk):]
			ct, err := cs.Encrypt(nil, nil, chunk)
			if err == nil {
				err = writeFrame(raw, ct)
			}
			if err != nil {
				errc <- err
				return
			}
		}
		errc <- nil
	}()
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("flynn->lochness payload differs")
	}
}

func TestDW_5_1_LochnessInitiatorFlynnResponder(t *testing.T) {
	cliKey, srvKey := privKey(t, 0x11), privKey(t, 0x22)
	msg1, finish, err := noise.Initiate(noise.ClientOptions{Machine: cliKey, Server: srvKey.Public(), Prologue: prologue, Rand: fixedRand(0xa1)})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(msg1) != goldenMsg1 {
		t.Fatalf("msg1 = %x, want golden", msg1)
	}
	hs, err := flynn.NewHandshakeState(flynn.Config{CipherSuite: suite(), Random: fixedRand(0xb2), Pattern: flynn.HandshakeIK, Prologue: prologue, StaticKeypair: dhKey(srvKey)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		t.Fatalf("flynn rejects lochness msg1: %v", err)
	}
	if !bytes.Equal(hs.PeerStatic(), cliKey.Public().UntypedBytes()) {
		t.Fatal("flynn learned the wrong initiator static key")
	}
	msg2, recv, send, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	frame2 := binary.BigEndian.AppendUint16(nil, uint16(len(msg2)))
	if hex.EncodeToString(append(frame2, msg2...)) != goldenFrame2 {
		t.Fatalf("flynn msg2 = %x, want golden", msg2)
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go writeFrame(b, msg2)
	c, err := finish(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	hh := c.HandshakeHash()
	if !bytes.Equal(hh[:], hs.ChannelBinding()) || hex.EncodeToString(hh[:]) != goldenHash {
		t.Fatalf("handshake hash %x, flynn %x", hh, hs.ChannelBinding())
	}
	toFlynn(t, c, b, recv, payload(t))
	fromFlynn(t, c, b, send, payload(t))
}

func TestDW_5_1_FlynnInitiatorLochnessResponder(t *testing.T) {
	cliKey, srvKey := privKey(t, 0x11), privKey(t, 0x22)
	hs, err := flynn.NewHandshakeState(flynn.Config{CipherSuite: suite(), Random: fixedRand(0xa1), Pattern: flynn.HandshakeIK, Initiator: true, Prologue: prologue, StaticKeypair: dhKey(cliKey), PeerStatic: srvKey.Public().UntypedBytes()})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(msg1) != goldenMsg1 {
		t.Fatalf("flynn msg1 = %x, want golden", msg1)
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	type res struct {
		c   *noise.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := noise.Respond(context.Background(), a, msg1, noise.ServerOptions{Key: srvKey, Prologue: prologue, Rand: fixedRand(0xb2)})
		ch <- res{c, err}
	}()
	msg2, err := readFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	frame2 := append(binary.BigEndian.AppendUint16(nil, uint16(len(msg2))), msg2...)
	if hex.EncodeToString(frame2) != goldenFrame2 {
		t.Fatalf("lochness msg2 frame = %x, want golden", frame2)
	}
	_, send, recv, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		t.Fatalf("flynn rejects lochness msg2: %v", err)
	}
	if r.c.Peer() != cliKey.Public() {
		t.Fatal("lochness learned the wrong initiator static key")
	}
	hh := r.c.HandshakeHash()
	if !bytes.Equal(hh[:], hs.ChannelBinding()) {
		t.Fatalf("handshake hash %x, flynn %x", hh, hs.ChannelBinding())
	}
	toFlynn(t, r.c, b, recv, payload(t))
	fromFlynn(t, r.c, b, send, payload(t))
}
