package derpfake

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"tailscale.com/derp"
	"tailscale.com/types/key"
)

// client writes s to the near end of a pipe whose far end Accept serves.
func serve(t *testing.T, r Relay, script func(near net.Conn)) (*Session, error) {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() { near.Close(); far.Close() })
	go script(near)
	return r.Accept(far)
}

const upgrade = "GET /derp HTTP/1.1\r\nHost: d\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"

// Accept fails on a broken request, a request that is not a DERP
// upgrade, a client that leaves before the greeting or after it, and a
// first client frame that is not ClientInfo.
func TestAcceptErrors(t *testing.T) {
	relay := Relay{Key: key.NewNode()}
	for name, script := range map[string]func(net.Conn){
		"closed":                   func(c net.Conn) { c.Close() },
		"not an upgrade":           func(c net.Conn) { c.Write([]byte("GET /derp HTTP/1.1\r\nHost: d\r\n\r\n")) },
		"gone before the greeting": func(c net.Conn) { c.Write([]byte(upgrade)); c.Close() },
		"gone after the greeting": func(c net.Conn) {
			c.Write([]byte(upgrade))
			bufio.NewReader(c).ReadString('\n')
			c.Close()
		},
		"wrong first frame": func(c net.Conn) {
			c.Write([]byte(upgrade))
			go bufio.NewReader(c).WriteTo(discard{})
			bw := bufio.NewWriter(c)
			derp.WriteFrame(bw, derp.FrameKeepAlive, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := serve(t, relay, script); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Session frames: a failed write is reported, NextPacket skips other
// frames and reports a read error, Pipe refuses a done context.
func TestSession(t *testing.T) {
	near, far := net.Pipe()
	s := &Session{conn: far, br: bufio.NewReader(far), bw: bufio.NewWriter(far)}
	go func() {
		bw := bufio.NewWriter(near)
		derp.WriteFrame(bw, derp.FrameKeepAlive, nil)
		dst := key.NewNode().Public()
		derp.WriteFrame(bw, derp.FrameSendPacket, append(dst.AppendTo(nil), 'x'))
		near.Close()
	}()
	if _, data, err := s.NextPacket(); err != nil || string(data) != "x" {
		t.Fatalf("%q %v", data, err)
	}
	if _, _, err := s.NextPacket(); err == nil {
		t.Fatal("read from a closed pipe")
	}
	s.Close()
	if err := s.Packet(key.NodePublic{}, nil); err == nil {
		t.Fatal("write to a closed pipe")
	}
	s.Discard() // returns at once
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Pipe(func(int, net.Conn) {})(ctx, "tcp", "x"); err == nil {
		t.Fatal("dial with a done context")
	}
}

// A refused upgrade is answered with its status.
func TestRefusedUpgrade(t *testing.T) {
	got := make(chan string, 1)
	_, err := serve(t, Relay{Key: key.NewNode(), Status: http.StatusForbidden}, func(c net.Conn) {
		c.Write([]byte(upgrade))
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
	})
	if err != nil || !strings.Contains(<-got, "403") {
		t.Fatal(err)
	}
}
