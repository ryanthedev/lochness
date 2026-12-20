package derptest

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/platform/httpx"
)

// fakeRelay accepts one TCP connection and runs serve on it.
func fakeRelay(t *testing.T, serve func(c net.Conn, br *bufio.Reader)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		serve(c, br)
	}()
	return "http://" + ln.Addr().String() + "/derp"
}

const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n"

// greet sends the 101 and a server key frame and reads the client's key.
func greet(c net.Conn, br *bufio.Reader) {
	io.WriteString(c, switching)
	bw := bufio.NewWriter(c)
	derp.WriteFrame(bw, derp.FrameServerKey, append([]byte(derp.Magic), key.NewNode().Public().AppendTo(nil)...))
	derp.ReadFrameHeader(br)
}

func TestDialFailures(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	k := key.NewNode()
	if _, err := Dial(ctx, "://bad", k); err == nil {
		t.Error("bad URL accepted")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := Dial(ctx, "http://"+addr+"/derp", k); err == nil {
		t.Error("dial to a closed port succeeded")
	}
	for name, serve := range map[string]func(net.Conn, *bufio.Reader){
		"no response": func(net.Conn, *bufio.Reader) {},
		"not 101": func(c net.Conn, _ *bufio.Reader) {
			io.WriteString(c, "HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n")
		},
		"no server key": func(c net.Conn, _ *bufio.Reader) { io.WriteString(c, switching) },
	} {
		if _, err := Dial(ctx, fakeRelay(t, serve), k); err == nil {
			t.Errorf("%s: Dial succeeded", name)
		}
	}
	// The request write fails on a closed connection.
	a, b := net.Pipe()
	b.Close()
	u, _ := url.Parse("http://x/derp")
	if _, err := upgrade(ctx, a, u, k, nil); err == nil {
		t.Error("upgrade on a closed connection succeeded")
	}
}

// A refused upgrade reports the status line and the body, through
// httpx.StatusError.
func TestP5_DW_3_6_UpgradeRefusalKeepsStatusAndBody(t *testing.T) {
	url := fakeRelay(t, func(c net.Conn, _ *bufio.Reader) {
		io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nfull")
	})
	_, err := Dial(t.Context(), url, key.NewNode())
	var se *httpx.StatusError
	if want := `derptest: upgrade: server answered "503 Service Unavailable": "full"`; err == nil || err.Error() != want ||
		!errors.As(err, &se) || se.Code != http.StatusServiceUnavailable {
		t.Fatalf("Dial = %v, want %q wrapping a 503 StatusError", err, want)
	}
}

func TestAdmittedNeedsServerInfo(t *testing.T) {
	url := fakeRelay(t, func(c net.Conn, br *bufio.Reader) {
		greet(c, br)
		bw := bufio.NewWriter(c)
		derp.WriteFrame(bw, derp.FrameKeepAlive, nil)
		io.Copy(io.Discard, br)
	})
	c, err := Dial(t.Context(), url, key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Admitted(); err == nil {
		t.Fatal("a keepalive taken for ServerInfo")
	}
}

func TestRecvPacketAndWaitClosed(t *testing.T) {
	closeNow := make(chan struct{})
	url := fakeRelay(t, func(c net.Conn, br *bufio.Reader) {
		greet(c, br)
		bw := bufio.NewWriter(c)
		derp.WriteFrame(bw, derp.FrameKeepAlive, nil)
		src := key.NewNode().Public()
		derp.WriteFrame(bw, derp.FrameRecvPacket, append(src.AppendTo(nil), "data"...))
		<-closeNow
	})
	c, err := Dial(t.Context(), url, key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, data, err := c.RecvPacket(); err != nil || string(data) != "data" {
		t.Fatalf("RecvPacket: %q %v", data, err)
	}
	if _, err := c.WaitClosed(50 * time.Millisecond); !errors.Is(err, ErrStillOpen) {
		t.Fatalf("WaitClosed on an open connection: %v", err)
	}
	if _, _, err := c.RecvPacket(); err == nil {
		t.Fatal("RecvPacket after the connection closed")
	}
	close(closeNow)

	// A relay that closes the connection.
	url = fakeRelay(t, func(c net.Conn, br *bufio.Reader) { greet(c, br) })
	c2, err := Dial(t.Context(), url, key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.WaitClosed(5 * time.Second); err != nil {
		t.Fatalf("WaitClosed: %v", err)
	}
}

func TestAdmittedRefused(t *testing.T) {
	url := fakeRelay(t, greet) // closes after the client key: a refusal
	c, err := Dial(t.Context(), url, key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Admitted(); err == nil {
		t.Fatal("closed connection taken as admitted")
	}
}

func TestAdmittedOnServerInfo(t *testing.T) {
	url := fakeRelay(t, func(c net.Conn, br *bufio.Reader) {
		io.WriteString(c, switching)
		bw := bufio.NewWriter(c)
		srv := key.NewNode()
		derp.WriteFrame(bw, derp.FrameServerKey, append([]byte(derp.Magic), srv.Public().AppendTo(nil)...))
		_, n, _ := derp.ReadFrameHeader(br)
		info := make([]byte, n)
		io.ReadFull(br, info)
		client := key.NodePublicFromRaw32(mem.B(info[:32]))
		derp.WriteFrame(bw, derp.FrameServerInfo, srv.SealTo(client, []byte(`{"version":2}`)))
		io.Copy(io.Discard, br)
	})
	c, err := Dial(t.Context(), url, key.NewNode())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Admitted(); err != nil {
		t.Fatalf("ServerInfo not taken as admission: %v", err)
	}
}
