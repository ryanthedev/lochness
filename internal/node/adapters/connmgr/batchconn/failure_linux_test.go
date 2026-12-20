package batchconn

import (
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

// DW-13.4: a kill switch that is not a boolean is ignored (the offload
// stays on) and logged once per process, however many sockets open; an
// empty value is unset and logs nothing.
func TestP5_DW_13_4_KillSwitchNotBoolean(t *testing.T) {
	warned.Clear()
	t.Cleanup(warned.Clear)
	t.Setenv(EnvDisableGSO, "yes")
	var logs logtest.Recorder
	for range 3 {
		if gso, _ := linux(t, listen(t, "udp4", Options{BatchSize: 128, Logf: logs.Logf})).Offload(); !gso {
			t.Fatalf("%s=yes turned GSO off", EnvDisableGSO)
		}
	}
	want := `batchconn: LOCHNESS_DISABLE_GSO="yes" is not a boolean; ignoring`
	if n := countLines(logs.Lines(), "is not a boolean"); n != 1 || !slices.Contains(logs.Lines(), want) {
		t.Fatalf("logs %q, want %q once", logs.Lines(), want)
	}
	// Another bad value, on the other switch, is its own line.
	t.Setenv(EnvDisableGRO, "nope")
	if _, gro := linux(t, listen(t, "udp4", Options{BatchSize: 128, Logf: logs.Logf})).Offload(); !gro {
		t.Fatalf("%s=nope turned GRO off", EnvDisableGRO)
	}
	if !slices.Contains(logs.Lines(), `batchconn: LOCHNESS_DISABLE_GRO="nope" is not a boolean; ignoring`) {
		t.Fatalf("logs %q", logs.Lines())
	}
	// Empty is unset: no line, offloads on.
	var quiet logtest.Recorder
	t.Setenv(EnvDisableGSO, "")
	t.Setenv(EnvDisableGRO, "")
	warned.Clear()
	if gso, gro := linux(t, listen(t, "udp4", Options{BatchSize: 128, Logf: quiet.Logf})).Offload(); !gso || !gro {
		t.Fatalf("empty kill switches: gso %v gro %v", gso, gro)
	}
	if quiet.Has("not a boolean") {
		t.Fatalf("empty value logged: %q", quiet.Lines())
	}
}

func countLines(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// DW-13.4: the startup line starts with the socket's prefix, keeps
// "GSO <bool>, GRO <bool>" adjacent (bench-udp.sh greps it) and ends with
// whether the kernel's receive-queue drop counter is on.
func TestP5_DW_13_4_StartupLine(t *testing.T) {
	var logs logtest.Recorder
	c := listen(t, "udp4", Options{BatchSize: 128, Logf: logs.Logf})
	want := fmt.Sprintf("batchconn: udp %s: recvmmsg/sendmmsg, batch 128, GSO true, GRO true, rxq-ovfl true", c.LocalAddr())
	if l := logs.Lines(); len(l) != 1 || l[0] != want {
		t.Fatalf("logs %q, want %q", l, want)
	}
	// The counter refused: rxq-ovfl false, the offloads unaffected.
	real := setsockopt
	swap(t, &setsockopt, func(fd, level, opt, value int) error {
		if level == unix.SOL_SOCKET && opt == unix.SO_RXQ_OVFL {
			return unix.ENOPROTOOPT
		}
		return real(fd, level, opt, value)
	})
	var logs2 logtest.Recorder
	listen(t, "udp4", Options{BatchSize: 128, Logf: logs2.Logf})
	if l := logs2.Lines(); len(l) != 1 || !strings.HasSuffix(l[0], ", GSO true, GRO true, rxq-ovfl false") {
		t.Fatalf("logs %q", l)
	}
}

// DW-13.4: a GRO read with a malformed (too small) segment size splits
// into more datagrams than there are slots; the ones that do not fit are
// dropped and counted in SplitDrops.
func TestP5_DW_13_4_SplitDrops(t *testing.T) {
	c := linux(t, listen(t, "udp4", Options{BatchSize: 128}))
	if !c.gro {
		t.Fatal("GRO off: the lab kernel has it")
	}
	gro := cmsg(unix.SOL_UDP, unix.UDP_GRO, []byte{1, 0}) // segment size 1
	swap(t, &recvmmsg, func(_ uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		for i := range hdrs {
			h := &hdrs[i]
			h.Len = 100
			copy(unsafe.Slice(h.Hdr.Control, oobSize), gro)
			h.Hdr.SetControllen(len(gro))
		}
		return len(hdrs), 0
	})
	// 128 slots: GRO reads land in the last 2. The first read's 100
	// segments fill slots 0-99; the second's fit slots 100-127, and its
	// other 72 are dropped.
	n, err := c.ReadBatch(slots(128, 2048))
	if n != 128 || err != nil || c.SplitDrops() != 72 {
		t.Fatalf("ReadBatch = %d, %v; SplitDrops %d, want 72", n, err, c.SplitDrops())
	}
	if _, err := c.ReadBatch(slots(128, 2048)); err != nil || c.SplitDrops() != 144 {
		t.Fatalf("second ReadBatch: %v; SplitDrops %d, want 144 (cumulative)", err, c.SplitDrops())
	}
}

// split counts only what it drops: a zero-length read (segment size 0)
// and reads that fit count nothing.
func TestSplitDropsCountsOnlyDrops(t *testing.T) {
	c := linux(t, listen(t, "udp4", Options{BatchSize: 4}))
	st := c.newState()
	msgs := slots(4, 64)
	msgs[2].N, msgs[3].N = 0, 20 // read 3 has no GRO size: one datagram
	st.n = 2
	if n := c.split(msgs, 2, st); n != 1 || c.SplitDrops() != 0 {
		t.Fatalf("split = %d, SplitDrops %d", n, c.SplitDrops())
	}
}
