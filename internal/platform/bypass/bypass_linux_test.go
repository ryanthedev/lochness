package bypass

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// DW-7.3 (Linux): every socket made through the hook (a TCP dial, Dial,
// a UDP listen) gets lochness's mark before it connects or binds; a
// socket that cannot be marked is not used.
func TestP3_DW_7_3_LinuxMark(t *testing.T) {
	r := &recorder{}
	h := New(Options{Setsockopt: r.set})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() // drop: test cleanup
	c, err := h.Dial(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close() // drop: test cleanup
	pc, err := h.ListenConfig().ListenPacket(context.Background(), "udp6", "[::1]:0")
	if err != nil {
		t.Skip(err) // no IPv6 loopback in this sandbox
	}
	pc.Close() // drop: test cleanup
	want := opt{unix.SOL_SOCKET, unix.SO_MARK, Mark}
	if got := r.calls(); !slices.Equal(got, []opt{want, want}) { // one per socket (a closed one's fd may be reused)
		t.Fatalf("setsockopt calls %+v", got)
	}
	r.err = errors.New("operation not permitted")
	if _, err := h.Dialer().Dial("tcp", ln.Addr().String()); err == nil || !strings.Contains(err.Error(), "setting the socket mark 0x2000000: operation not permitted") {
		t.Fatalf("unmarkable socket: %v", err)
	}
	if New(Options{}).o.Setsockopt == nil {
		t.Fatal("no default setsockopt")
	}
}
