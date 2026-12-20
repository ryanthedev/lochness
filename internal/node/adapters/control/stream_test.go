package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/noise"
)

// pushes serves a stream: it checks the request asks for one, writes the
// envelopes and, unless hold, closes the connection.
func pushes(t *testing.T, hold bool, envs ...wire.MapResponse) func(*noise.Conn, wire.Request) {
	return func(nc *noise.Conn, req wire.Request) {
		var mr wire.MapRequest
		if json.Unmarshal(req.Body, &mr) != nil || !mr.Stream {
			t.Errorf("not a stream request: %s", req.Body)
		}
		for _, e := range envs {
			wire.WriteResponse(nc, wire.RouteMap, e, "")
		}
		if hold {
			io.Copy(io.Discard, nc) // until the client closes
		}
	}
}

// Map with Stream passes every envelope, keepalives included, to
// onNetmap on one connection and ends with an error when the server
// closes the stream.
func TestStreamDeliversEveryEnvelope(t *testing.T) {
	f, url := newFakeServer(t)
	peer := selfNode
	peer.ID, peer.NodeKey = 2, keys.NodePublicFromRaw32([32]byte{9})
	f.stream = pushes(t, false, wire.MapResponse{Self: selfNode}, wire.MapResponse{KeepAlive: true},
		wire.MapResponse{Self: selfNode, Peers: []wire.Node{peer}})
	_, cl := newClient(t, f, url, Options{})
	var got []*wire.MapResponse
	err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(m *wire.MapResponse) error {
		got = append(got, m)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "reading the map response") {
		t.Fatalf("Map = %v, want the stream's end", err)
	}
	if len(got) != 3 || !got[1].KeepAlive || len(got[2].Peers) != 1 || len(f.peers) != 1 {
		t.Fatalf("got %d envelopes over %d connections: %+v", len(got), len(f.peers), got)
	}
}

// A stream that drops in the middle of an envelope ends with an error;
// the partial envelope never reaches onNetmap.
func TestStreamDropMidMessage(t *testing.T) {
	f, url := newFakeServer(t)
	f.stream = func(nc *noise.Conn, _ wire.Request) {
		wire.WriteResponse(nc, wire.RouteMap, wire.MapResponse{Self: selfNode}, "")
		nc.Write([]byte{0, 0, 1, 0, '{', '"', 'v'}) // a 256-byte envelope cut after 3 bytes
	}
	_, cl := newClient(t, f, url, Options{})
	calls := 0
	err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error { calls++; return nil })
	if !errors.Is(err, io.ErrUnexpectedEOF) || calls != 1 {
		t.Fatalf("Map = %v after %d netmaps, want an unexpected EOF after 1", err, calls)
	}
}

// onNetmap's error ends the stream and is returned as is; cancelling ctx
// ends a stream that the server holds open.
func TestStreamEnds(t *testing.T) {
	f, url := newFakeServer(t)
	f.stream = pushes(t, true, wire.MapResponse{Self: selfNode})
	_, cl := newClient(t, f, url, Options{})
	stop := errors.New("stop")
	if err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error { return stop }); err != stop {
		t.Fatalf("onNetmap error: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan struct{})
	done := make(chan error)
	go func() {
		done <- cl.Map(ctx, wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error { close(first); return nil })
	}()
	<-first
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Map after cancel = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not end the stream")
	}
}

// A refused stream: the stream-limit envelope is a plain retryable
// error, not-authorized is core.ErrNotAuthorized; an envelope that breaks
// the limits (a keepalive carrying a netmap) ends the stream.
func TestStreamRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		serve func(*noise.Conn, wire.Request)
		check func(error) bool
	}{
		"stream limit": {func(nc *noise.Conn, _ wire.Request) { wire.WriteResponse(nc, wire.RouteMap, nil, wire.ErrStreamLimit) },
			func(err error) bool {
				return strings.Contains(err.Error(), `"stream limit"`) && !errors.Is(err, core.ErrNotAuthorized)
			}},
		"not authorized": {func(nc *noise.Conn, _ wire.Request) {
			wire.WriteResponse(nc, wire.RouteMap, nil, wire.ErrNotAuthorized)
		},
			func(err error) bool { return errors.Is(err, core.ErrNotAuthorized) }},
		"bad keepalive": {pushes(t, false, wire.MapResponse{KeepAlive: true, Self: selfNode}),
			func(err error) bool { return strings.Contains(err.Error(), "keepalive carries a netmap") }},
	} {
		t.Run(name, func(t *testing.T) {
			f, url := newFakeServer(t)
			f.stream = tc.serve
			_, cl := newClient(t, f, url, Options{})
			calls := 0
			err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error { calls++; return nil })
			if err == nil || !tc.check(err) || calls != 0 {
				t.Fatalf("Map = %v after %d netmaps", err, calls)
			}
		})
	}
}

// pipeAddrConn reports a local address that is no ip:port.
type pipeAddrConn struct{ net.Conn }

func (pipeAddrConn) LocalAddr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// DW-6.7 (control): StreamLocalAddr is the open stream's local address
// (the one the server sees as its peer), false before and after the
// stream; a one-shot call during the stream leaves it alone; a conn
// whose local address is no ip:port reports false.
func TestStreamLocalAddr(t *testing.T) {
	f, url := newFakeServer(t)
	remote := make(chan string, 1)
	f.stream = func(nc *noise.Conn, req wire.Request) {
		var mr wire.MapRequest
		json.Unmarshal(req.Body, &mr)
		wire.WriteResponse(nc, wire.RouteMap, wire.MapResponse{Self: selfNode}, "")
		if mr.Stream {
			remote <- nc.RemoteAddr().String()
			io.Copy(io.Discard, nc)
		}
	}
	_, cl := newClient(t, f, url, Options{})
	if _, ok := cl.StreamLocalAddr(); ok {
		t.Fatal("an address before any stream")
	}
	stop := errors.New("stop")
	err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error {
		ap, ok := cl.StreamLocalAddr()
		if got := <-remote; !ok || ap.String() != got {
			t.Errorf("stream address %v %v, server sees %s", ap, ok, got)
		}
		if err := cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(*wire.MapResponse) error { return nil }); err != nil {
			t.Error(err)
		}
		if ap2, ok := cl.StreamLocalAddr(); !ok || ap2 != ap {
			t.Errorf("after a one-shot call: %v %v", ap2, ok)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if _, ok := cl.StreamLocalAddr(); ok {
		t.Fatal("an address after the stream ended")
	}
	dial := func(ctx context.Context, n, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, n, a)
		return pipeAddrConn{c}, err
	}
	_, cl = newClient(t, f, url, Options{Dial: dial})
	err = cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey, Stream: true}, func(*wire.MapResponse) error {
		<-remote
		if _, ok := cl.StreamLocalAddr(); ok {
			t.Error("an address that is no ip:port reported")
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
}
