// Package derpfake is a scripted DERP relay for tests of the node's DERP
// client: it answers the HTTP upgrade and the DERP handshake on one
// connection (stopping early at a chosen stage to fake a stuck relay, or
// sealing its ServerInfo with a key other than the one it claims) and
// then sends and reads frames as the test asks. Over net.Pipe it runs
// inside a testing/synctest bubble.
//
// Layer: test support under connmgr (imported only by tests).
package derpfake

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/types/key"
)

// Stage is how far Accept takes the handshake before it stops answering
// (the conn stays open).
type Stage int

const (
	Full           Stage = iota // the whole handshake, ServerInfo included
	BeforeUpgrade               // read the request, never answer it
	BeforeGreeting              // answer 101, then send nothing
	BeforeInfo                  // 101, greeting, read ClientInfo, then nothing
)

// Relay is how Accept answers.
type Relay struct {
	Key      key.NodePrivate // seals ServerInfo
	Greeting key.NodePublic  // the key in the greeting; zero = Key's
	Stop     Stage
	Status   int // the upgrade's HTTP status; 0 = 101
}

// Accept runs the relay side of the handshake on nc and returns the
// session. With Stop set it returns after that stage; with a Status
// other than 101 after answering it.
func (r Relay) Accept(nc net.Conn) (*Session, error) {
	s := &Session{conn: nc, br: bufio.NewReader(nc), bw: bufio.NewWriter(nc)}
	req, err := http.ReadRequest(s.br)
	if err != nil {
		return nil, err
	}
	if req.Header.Get("Upgrade") != "DERP" || req.URL.Path != "/derp" {
		return nil, fmt.Errorf("derpfake: request %s %s, Upgrade %q", req.Method, req.URL, req.Header.Get("Upgrade"))
	}
	if r.Stop == BeforeUpgrade {
		return s, nil
	}
	status := r.Status
	if status == 0 {
		status = http.StatusSwitchingProtocols
	}
	fmt.Fprintf(s.bw, "HTTP/1.1 %d %s\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n", status, http.StatusText(status))
	if status != http.StatusSwitchingProtocols || r.Stop == BeforeGreeting {
		return s, s.bw.Flush()
	}
	greet := r.Greeting
	if greet.IsZero() {
		greet = r.Key.Public()
	}
	// The 101 and the greeting go out in one write: over net.Pipe a
	// separate greeting would block while a pinned client, which does not
	// read it, writes its ClientInfo.
	if err := derp.WriteFrame(s.bw, derp.FrameServerKey, greet.AppendTo([]byte(derp.Magic))); err != nil {
		return nil, err
	}
	t, b, err := s.Next()
	if err != nil {
		return nil, err
	}
	if t != derp.FrameClientInfo || len(b) < 32 {
		return nil, fmt.Errorf("derpfake: first client frame %v (%d bytes)", t, len(b))
	}
	s.Client = key.NodePublicFromRaw32(mem.B(b[:32]))
	if r.Stop == BeforeInfo {
		return s, nil
	}
	info, _ := json.Marshal(derp.ServerInfo{Version: derp.ProtocolVersion}) // drop: a struct of an int always marshals
	return s, s.Frame(derp.FrameServerInfo, r.Key.SealTo(s.Client, info))
}

// Session is one accepted connection.
type Session struct {
	Client key.NodePublic // the client's key, from its ClientInfo
	conn   net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex
	bw     *bufio.Writer
}

// Frame writes one frame.
func (s *Session) Frame(t derp.FrameType, b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return derp.WriteFrame(s.bw, t, b) // flushes
}

// Packet relays data from src to the client.
func (s *Session) Packet(src key.NodePublic, data []byte) error {
	return s.Frame(derp.FrameRecvPacket, append(src.AppendTo(nil), data...))
}

// Ping sends a ping.
func (s *Session) Ping(data [8]byte) error { return s.Frame(derp.FramePing, data[:]) }

// PeerGone tells the client that peer left.
func (s *Session) PeerGone(peer key.NodePublic) error {
	return s.Frame(derp.FramePeerGone, append(peer.AppendTo(nil), byte(derp.PeerGoneReasonDisconnected)))
}

// Next reads the client's next frame.
func (s *Session) Next() (derp.FrameType, []byte, error) {
	t, n, err := derp.ReadFrameHeader(s.br)
	if err != nil {
		return 0, nil, err
	}
	b := make([]byte, n)
	_, err = io.ReadFull(s.br, b)
	return t, b, err
}

// NextPacket reads client frames until a SendPacket and returns its
// destination and payload.
func (s *Session) NextPacket() (dst key.NodePublic, data []byte, err error) {
	for {
		t, b, err := s.Next()
		if err != nil {
			return key.NodePublic{}, nil, err
		}
		if t == derp.FrameSendPacket && len(b) >= 32 {
			return key.NodePublicFromRaw32(mem.B(b[:32])), b[32:], nil
		}
	}
}

// Discard reads and drops client frames until the conn fails.
func (s *Session) Discard() {
	for {
		if _, _, err := s.Next(); err != nil {
			return
		}
	}
}

// Close closes the conn.
func (s *Session) Close() error { return s.conn.Close() }

// Pipe returns a Dial func for the client under test: each call makes a
// net.Pipe, runs accept with the attempt number (from 0) and the far end
// on a new goroutine, and returns the near end. A Dial whose ctx is
// already done fails.
func Pipe(accept func(attempt int, nc net.Conn)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	var mu sync.Mutex
	n := 0
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		near, far := net.Pipe()
		go accept(i, far)
		return near, nil
	}
}
