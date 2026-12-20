package httpapi

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/poll"
	"github.com/ryanthedev/lochness/internal/platform/tlstest"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// serveTLSOn is serveOn behind TLS with a leaf of ca for 127.0.0.1.
func serveTLSOn(t *testing.T, e *env, ca *tlstest.CA) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- e.s.Serve(ctx, tls.NewListener(ln, ca.ServerConfig("127.0.0.1"))) }()
	return ln.Addr().String(), func() {
		cancel()
		if err := <-errc; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}
}

// DW-2.8: 1000 failed TLS handshakes (garbage instead of a ClientHello)
// log at most log2(1000)+1 ErrorLog lines, each with its running count
// and the handshake error text kept.
func TestP3_DW_2_8_TLSHandshakeFloodThrottled(t *testing.T) {
	e := newEnv(t, Options{})
	addr, stop := serveTLSOn(t, e, tlstest.NewCA(t, "srv"))
	defer stop()
	const n = 1000
	for range n {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET / HTTP/1.1\r\n\r\n")) // not a ClientHello
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		c.Read(make([]byte, 64)) // the server answers and closes
		c.Close()
	}
	poll.Until(t, 5*time.Second, "the 512th handshake error line", func() bool { return e.logs.Has("(line 512)") },
		func() string { return fmt.Sprintf("logs %q", e.logs.Lines()) })
	re := regexp.MustCompile(`^httpapi: http: TLS handshake error from 127\.0\.0\.1:\d+: .* \(line (\d+)\)$`)
	var lines []string
	for _, l := range e.logs.Lines() {
		if strings.Contains(l, "TLS handshake error") {
			lines = append(lines, l)
			if !re.MatchString(l) {
				t.Errorf("line %q", l)
			}
		}
	}
	if len(lines) != 10 { // 1, 2, 4, ..., 512 (log2(1000)+1 = 10.97)
		t.Fatalf("%d handshake error lines, want 10: %q", len(lines), lines)
	}
}

// DW-2.8: post-OpenStream stream errors from many nodes are throttled per
// class (data on the stream; a broken stream), each line with the remote
// address and its class count.
func TestP3_DW_2_8_StreamErrorsThrottled(t *testing.T) {
	e := newEnv(t, Options{}, hub(core.HubConfig{}))
	addr, stop := serveOn(t, e)
	defer stop()
	const nodes = 20
	for i := range nodes {
		m := e.machineNode(t, byte(i+1))
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		nc := upgradeOn(t, raw, m, e.key.Public())
		call(t, nc, wire.RouteMap, streamReq(byte(i+1)))
		if i%2 == 0 {
			nc.Write([]byte("x")) // data on the stream
		} else {
			raw.Write(append([]byte{0, 20}, make([]byte, 20)...)) // a broken frame
		}
		waitStreams(t, e, 0)
		raw.Close()
	}
	count := func(sub string) (n int) {
		for _, l := range e.logs.Lines() {
			if strings.Contains(l, sub) {
				n++
				if !regexp.MustCompile(`^httpapi: control from 127\.0\.0\.1:\d+: machine `).MatchString(l) || !strings.Contains(l, "(failure ") {
					t.Errorf("line %q lacks the remote address or the count", l)
				}
			}
		}
		return n
	}
	// 10 of each class: lines at 1, 2, 4 and 8 (a 5th would need 16).
	poll.Until(t, 5*time.Second, "4 lines of each class", func() bool {
		return count("sent data on its map stream") == 4 && count(": map stream: ") == 4
	}, func() string { return fmt.Sprintf("logs %q", e.logs.Lines()) })
}
