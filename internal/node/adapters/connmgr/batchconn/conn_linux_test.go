//go:build linux

package batchconn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

// swap replaces a seam for one test.
func swap[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func linux(t *testing.T, c Conn) *linuxConn {
	t.Helper()
	return c.(*linuxConn)
}

// countGRO wraps recvmmsg and counts reads that carried a UDP_GRO
// segment size (coalesced datagrams).
func countGRO(t *testing.T) *atomic.Int64 {
	var n atomic.Int64
	real := recvmmsg
	swap(t, &recvmmsg, func(fd uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		got, e := real(fd, hdrs)
		for i := range max(got, 0) {
			h := hdrs[i].Hdr
			if h.Controllen > 0 && groSize(unsafe.Slice(h.Control, h.Controllen)) > 0 {
				n.Add(1)
			}
		}
		return got, e
	})
	return &n
}

// DW-2.2/2.3: with GSO on the sender and GRO on the receiver, a run of
// equal datagrams (and a shorter tail) crosses loopback as coalesced
// reads and is split back into one datagram per slot, sizes intact; a
// lone datagram in GRO mode is not split.
func TestGROSplitAndGSO(t *testing.T) {
	coalesced := countGRO(t)
	rx := listen(t, "udp4", Options{BatchSize: 128})
	tx := listen(t, "udp4", Options{BatchSize: 128})
	if gso, gro := linux(t, rx).Offload(); !gso || !gro {
		t.Fatalf("offload gso %v gro %v: the lab kernel has both", gso, gro)
	}
	var out []Msg
	for range 10 {
		out = append(out, Msg{Buf: make([]byte, 1000), Addr: loopback(rx)})
	}
	out = append(out, Msg{Buf: make([]byte, 500), Addr: loopback(rx)})
	for i := range out {
		out[i].Buf[0] = byte(i)
	}
	if n, err := tx.WriteBatch(out); n != 11 || err != nil {
		t.Fatalf("WriteBatch = %d, %v", n, err)
	}
	got := readAll(t, rx, 11, 1<<16-1)
	for i, m := range got {
		want := 1000
		if i == 10 {
			want = 500
		}
		if m.N != want || m.Buf[0] != byte(i) || m.Addr != loopback(tx) {
			t.Fatalf("datagram %d: %d bytes, first byte %d, from %v", i, m.N, m.Buf[0], m.Addr)
		}
	}
	if coalesced.Load() == 0 {
		t.Fatal("no coalesced (GRO) read: the split path did not run")
	}
	if n, err := tx.WriteBatch(out[:1]); n != 1 || err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, rx, 1, 1<<16-1); got[0].N != 1000 {
		t.Fatalf("lone datagram: %d bytes", got[0].N)
	}
}

// DW-2.3: each kill switch turns its offload off; GRO is also off when
// the batch cannot hold a split read.
func TestKillSwitches(t *testing.T) {
	t.Setenv(EnvDisableGRO, "1")
	if gso, gro := linux(t, listen(t, "udp4", Options{BatchSize: 128})).Offload(); !gso || gro {
		t.Fatalf("%s=1: gso %v gro %v", EnvDisableGRO, gso, gro)
	}
	t.Setenv(EnvDisableGRO, "")
	t.Setenv(EnvDisableGSO, "true")
	if gso, gro := linux(t, listen(t, "udp4", Options{BatchSize: 128})).Offload(); gso || !gro {
		t.Fatalf("%s=true: gso %v gro %v", EnvDisableGSO, gso, gro)
	}
	if _, gro := linux(t, listen(t, "udp4", Options{BatchSize: MaxSegments - 1})).Offload(); gro {
		t.Fatal("GRO on with a batch smaller than MaxSegments")
	}
}

// A probe the kernel refuses leaves its offload off.
func TestProbeFailures(t *testing.T) {
	swap(t, &getsockopt, func(int, int, int) (int, error) { return 0, unix.ENOPROTOOPT })
	swap(t, &setsockopt, func(int, int, int, int) error { return unix.ENOPROTOOPT })
	if gso, gro := linux(t, listen(t, "udp4", Options{BatchSize: 128})).Offload(); gso || gro {
		t.Fatalf("gso %v gro %v after failed probes", gso, gro)
	}
}

// A socket without a file descriptor (SyscallConn fails) or a closed one
// (Control fails) is refused.
func TestNewConnErrors(t *testing.T) {
	if _, err := newConn(&net.UDPConn{}, Options{BatchSize: 1}.defaults()); err == nil {
		t.Fatal("newConn on a zero UDPConn succeeded")
	}
	uc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	uc.Close()
	if _, err := newConn(uc, Options{BatchSize: 1}.defaults()); err == nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("newConn on a closed UDPConn = %v", err)
	}
}

// recvmmsg: EINTR is retried in place; another errno is an error.
func TestRecvErrnos(t *testing.T) {
	rx := listen(t, "udp4", Options{BatchSize: 4})
	tx := listen(t, "udp4", Options{BatchSize: 4})
	real := recvmmsg
	var calls atomic.Int64
	swap(t, &recvmmsg, func(fd uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		if calls.Add(1) == 1 {
			return -1, unix.EINTR
		}
		return real(fd, hdrs)
	})
	tx.WriteBatch([]Msg{{Buf: []byte("x"), Addr: loopback(rx)}})
	if got := readAll(t, rx, 1, 64); got[0].N != 1 || calls.Load() < 2 {
		t.Fatalf("after EINTR: %d bytes, %d calls", got[0].N, calls.Load())
	}
	swap(t, &recvmmsg, func(uintptr, []unix.Mmsghdr) (int, syscall.Errno) { return -1, unix.ENOMEM })
	if _, err := rx.ReadBatch(slots(1, 64)); !errors.Is(err, unix.ENOMEM) || !strings.Contains(err.Error(), "recvmmsg") {
		t.Fatalf("ReadBatch = %v", err)
	}
	// More msgs than the batch: only the batch is used.
	swap(t, &recvmmsg, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		if len(hdrs) != 4 {
			t.Errorf("recvmmsg got %d headers", len(hdrs))
		}
		return 0, 0
	})
	if n, err := rx.ReadBatch(slots(9, 64)); n != 0 || err != nil {
		t.Fatalf("ReadBatch = %d, %v", n, err)
	}
	if n, err := rx.ReadBatch(nil); n != 0 || err != nil {
		t.Fatalf("empty ReadBatch = %d, %v", n, err)
	}
}

// send and recv retry EINTR in place and return false on EAGAIN, which
// tells the RawConn to wait for readiness and call again; any other
// result ends the call. They are called directly, not through the
// RawConn: the poller is edge-triggered, so a fake EAGAIN on a socket
// that is really ready gets no new readiness edge, and RawConn.Write
// (or Read) would wait for good.
func TestIOStateErrnos(t *testing.T) {
	st := linux(t, listen(t, "udp4", Options{BatchSize: 4})).newState()
	st.lo, st.cnt = 0, 4
	type seam = func(uintptr, []unix.Mmsghdr) (int, syscall.Errno)
	for _, io := range []struct {
		name string
		seam *seam
		call func(uintptr) bool
	}{{"send", &sendmmsg, st.send}, {"recv", &recvmmsg, st.recv}} {
		for _, tc := range []struct {
			errnos []syscall.Errno // one per call; 0 is a full batch
			done   bool
		}{
			{[]syscall.Errno{unix.EAGAIN}, false},
			{[]syscall.Errno{unix.EINTR, unix.EAGAIN}, false},
			{[]syscall.Errno{unix.EINTR, 0}, true},
			{[]syscall.Errno{unix.EPERM}, true},
		} {
			calls := 0
			swap(t, io.seam, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
				e := tc.errnos[calls]
				calls++
				if e != 0 {
					return -1, e
				}
				return len(hdrs), 0
			})
			last := tc.errnos[len(tc.errnos)-1]
			if done := io.call(0); done != tc.done || calls != len(tc.errnos) || st.errno != last || (last == 0 && st.n != 4) {
				t.Errorf("%s %v: done %v, %d calls, errno %v, n %d", io.name, tc.errnos, done, calls, st.errno, st.n)
			}
		}
	}
}

// sendmmsg through WriteBatch: EINTR is retried, a short send resumes
// after the sent headers, an errno and a send of nothing are errors, and
// EIO with GSO turns GSO off and resends. (EAGAIN: TestIOStateErrnos.)
func TestSendErrnos(t *testing.T) {
	var logs logtest.Recorder
	tx := listen(t, "udp4", Options{BatchSize: 4, Logf: logs.Logf})
	dst := netip.MustParseAddrPort("127.0.0.1:9")
	var seen []int
	script := []func() (int, syscall.Errno){
		func() (int, syscall.Errno) { return -1, unix.EINTR },
		func() (int, syscall.Errno) { return 1, 0 },
	}
	swap(t, &sendmmsg, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		seen = append(seen, len(hdrs))
		if len(script) > 0 {
			f := script[0]
			script = script[1:]
			return f()
		}
		return len(hdrs), 0
	})
	msgs := []Msg{{Buf: []byte("a"), Addr: dst}, {Buf: []byte("bb"), Addr: dst}, {Buf: []byte("c"), Addr: netip.MustParseAddrPort("127.0.0.1:10")}}
	// GSO coalesces a and bb? No: bb is larger than a, so three headers.
	if n, err := tx.WriteBatch(msgs); n != 3 || err != nil {
		t.Fatalf("WriteBatch = %d, %v", n, err)
	}
	if want := fmt.Sprint([]int{3, 3, 2}); fmt.Sprint(seen) != want {
		t.Fatalf("sendmmsg header counts %v, want %v", seen, want)
	}
	swap(t, &sendmmsg, func(uintptr, []unix.Mmsghdr) (int, syscall.Errno) { return -1, unix.EPERM })
	if _, err := tx.WriteBatch(msgs); !errors.Is(err, unix.EPERM) {
		t.Fatalf("errno: %v", err)
	}
	swap(t, &sendmmsg, func(uintptr, []unix.Mmsghdr) (int, syscall.Errno) { return 0, 0 })
	if _, err := tx.WriteBatch(msgs); err == nil || !strings.Contains(err.Error(), "sent nothing") {
		t.Fatalf("nothing sent: %v", err)
	}
	// EIO on a GSO send: GSO off, the batch resent without it.
	var gsoSends, plainSends int
	swap(t, &sendmmsg, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		if hdrs[0].Hdr.Controllen > 0 {
			gsoSends++
			return -1, unix.EIO
		}
		plainSends++
		return len(hdrs), 0
	})
	same := []Msg{{Buf: []byte("aa"), Addr: dst}, {Buf: []byte("bb"), Addr: dst}}
	if gso, _ := linux(t, tx).Offload(); !gso {
		t.Fatal("GSO off before EIO")
	}
	if n, err := tx.WriteBatch(same); n != 2 || err != nil {
		t.Fatalf("WriteBatch after EIO = %d, %v", n, err)
	}
	if gso, _ := linux(t, tx).Offload(); gso || gsoSends != 1 || plainSends != 1 || !strings.Contains(logs.Lines()[len(logs.Lines())-1], "refused GSO") {
		t.Fatalf("gso %v, %d GSO and %d plain sends, logs %q", gso, gsoSends, plainSends, logs.Lines())
	}
	// More msgs than the batch go out in batch-sized chunks; an error in a
	// later chunk reports what was sent.
	var chunks []int
	swap(t, &sendmmsg, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		chunks = append(chunks, len(hdrs))
		if len(chunks) == 2 {
			return -1, unix.EPERM
		}
		return len(hdrs), 0
	})
	many := make([]Msg, 6)
	for i := range many {
		many[i] = Msg{Buf: []byte{byte(i)}, Addr: netip.AddrPortFrom(dst.Addr(), uint16(100+i))}
	}
	if n, err := tx.WriteBatch(many); n != 4 || !errors.Is(err, unix.EPERM) || fmt.Sprint(chunks) != "[4 2]" {
		t.Fatalf("chunked WriteBatch = %d, %v, chunks %v", n, err, chunks)
	}
}

func TestRun(t *testing.T) {
	a, b := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:1")
	m := func(size int, to netip.AddrPort) Msg { return Msg{Buf: make([]byte, size), Addr: to} }
	for _, tc := range []struct {
		name string
		msgs []Msg
		want int
	}{
		{"one", []Msg{m(100, a)}, 1},
		{"same", []Msg{m(100, a), m(100, a), m(100, a)}, 3},
		{"other address", []Msg{m(100, a), m(100, b)}, 1},
		{"larger", []Msg{m(100, a), m(101, a)}, 1},
		{"shorter ends", []Msg{m(100, a), m(50, a), m(100, a)}, 2},
		{"payload limit", []Msg{m(40000, a), m(40000, a)}, 1},
	} {
		if got := run(tc.msgs); got != tc.want {
			t.Errorf("%s: run = %d, want %d", tc.name, got, tc.want)
		}
	}
	many := make([]Msg, MaxSegments+3)
	for i := range many {
		many[i] = m(10, a)
	}
	if got := run(many); got != MaxSegments {
		t.Errorf("run of %d = %d, want %d", len(many), got, MaxSegments)
	}
}

// cmsg builds one control message.
func cmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, unix.CmsgSpace(len(data)))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = level, typ
	h.SetLen(unix.CmsgLen(len(data)))
	copy(b[unix.CmsgLen(0):], data)
	return b
}

// The kernel's SO_RXQ_OVFL counter is read from the control data; a
// malformed control message is ignored.
func TestOverflowCounter(t *testing.T) {
	c := linux(t, listen(t, "udp4", Options{BatchSize: 4}))
	gro := cmsg(unix.SOL_UDP, unix.UDP_GRO, []byte{0x10, 0})
	c.noteOverflow(append(gro, cmsg(unix.SOL_SOCKET, unix.SO_RXQ_OVFL, []byte{7, 0, 0, 0})...))
	if c.RXQOverflows() != 7 {
		t.Fatalf("overflows = %d", c.RXQOverflows())
	}
	bad := cmsg(unix.SOL_SOCKET, unix.SO_RXQ_OVFL, []byte{9, 0, 0, 0})
	(*unix.Cmsghdr)(unsafe.Pointer(&bad[0])).SetLen(1000)
	c.noteOverflow(bad)
	if c.RXQOverflows() != 7 || groSize(bad) != 0 || groSize(gro) != 16 {
		t.Fatalf("overflows %d, gro sizes %d %d", c.RXQOverflows(), groSize(bad), groSize(gro))
	}
}

// split never writes into a slot whose own read is not split yet: the
// segments of a read that would overflow are dropped.
func TestSplitOverflowDropped(t *testing.T) {
	c := linux(t, listen(t, "udp4", Options{BatchSize: 4}))
	st := c.newState()
	msgs := slots(4, 64)
	at := 2
	for k := range 2 {
		msgs[at+k].N = 30
		copy(st.oob[k*oobSize:], cmsg(unix.SOL_UDP, unix.UDP_GRO, []byte{10, 0}))
		st.hdrs[k].Hdr.SetControllen(unix.CmsgSpace(2))
	}
	st.n = 2
	// Read 2 (at slot 2) has 3 segments: slots 0, 1, 2. Read 3 (slot 3)
	// would need slots 3, 4, 5: only slot 3 is free.
	if n := c.split(msgs, at, st); n != 4 {
		t.Fatalf("split = %d, want 4", n)
	}
	for i := range 4 {
		if msgs[i].N != 10 {
			t.Fatalf("slot %d: %d bytes", i, msgs[i].N)
		}
	}
}
