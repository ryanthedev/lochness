//go:build linux

package batchconn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// The socket calls, replaceable by tests (EAGAIN, EINTR, short batches,
// probe failures).
var (
	recvmmsg = func(fd uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		n, _, e := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&hdrs[0])), uintptr(len(hdrs)), 0, 0, 0)
		return int(n), e
	}
	sendmmsg = func(fd uintptr, hdrs []unix.Mmsghdr) (int, syscall.Errno) {
		n, _, e := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&hdrs[0])), uintptr(len(hdrs)), 0, 0, 0)
		return int(n), e
	}
	setsockopt = func(fd, level, opt, value int) error { return unix.SetsockoptInt(fd, level, opt, value) }
	getsockopt = func(fd, level, opt int) (int, error) { return unix.GetsockoptInt(fd, level, opt) }
)

// DefaultBatchSize is the desktop default batch: wireguard-go's ideal.
const DefaultBatchSize = 128

const (
	// maxGSOPayload is the largest UDP payload one GSO send may carry
	// (IPv4's limit; the kernel answers EMSGSIZE above it).
	maxGSOPayload = 1<<16 - 1 - 20 - 8
	// oobSize fits a UDP_GRO segment size and an SO_RXQ_OVFL counter.
	oobSize = 64
)

// linuxConn reads with recvmmsg and writes with sendmmsg through the
// socket's RawConn, with UDP GRO/GSO when the kernel has them.
type linuxConn struct {
	uc      *net.UDPConn
	rc      syscall.RawConn
	laddr   netip.AddrPort
	logf    lf.Func     // Options.Logf with "batchconn: udp <laddr>: " before every line
	gro     bool        // fixed at open
	gso     atomic.Bool // cleared when the kernel refuses a GSO send (EIO)
	readers chan *ioState
	writers sync.Pool // of *ioState
	batch   int
	ovfl    atomic.Uint32 // the socket's cumulative SO_RXQ_OVFL drops
	splits  atomic.Uint64 // GRO segments dropped by split
}

// ioState is one caller's preallocated message headers. fn is a method
// value built once, so the RawConn call does not allocate.
type ioState struct {
	c     *linuxConn
	hdrs  []unix.Mmsghdr
	iovs  []unix.Iovec
	names []unix.RawSockaddrInet6
	oob   []byte
	lo    int // first header of the call (sends resume after a short sendmmsg)
	cnt   int // end of the call's headers
	n     int
	errno syscall.Errno
	fn    func(fd uintptr) bool
}

// newConn takes uc over; on failure it closes it.
func newConn(uc *net.UDPConn, o Options) (Conn, error) {
	c, err := setup(uc, o)
	if err != nil {
		uc.Close()
		return nil, fmt.Errorf("batchconn: %w", err)
	}
	return c, nil
}

// socketBufSize is the target SO_RCVBUF/SO_SNDBUF on Linux UDP sockets
// (best-effort; capped by net.core.rmem_max / wmem_max).
const socketBufSize = 7 << 20

func setup(uc *net.UDPConn, o Options) (*linuxConn, error) {
	rc, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	laddr := localAddrPort(uc)
	c := &linuxConn{uc: uc, rc: rc, laddr: laddr, logf: lf.With(o.Logf, fmt.Sprintf("batchconn: udp %s: ", laddr)), batch: o.BatchSize,
		readers: make(chan *ioState, o.Readers)}
	noGSO, noGRO := killSwitch(EnvDisableGSO, o.Logf), killSwitch(EnvDisableGRO, o.Logf)
	var gso, gro, ovfl bool
	err = rc.Control(func(fd uintptr) {
		_ = setsockopt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, socketBufSize) // drop: best-effort kernel buffer sizing
		_ = setsockopt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, socketBufSize) // drop: best-effort kernel buffer sizing
		ovfl = setsockopt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1) == nil // the drop counter; best effort, reported below
		if !noGSO {
			_, e := getsockopt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
			gso = e == nil
		}
		if !noGRO && o.BatchSize >= MaxSegments {
			gro = setsockopt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) == nil
		}
	})
	if err != nil {
		return nil, err
	}
	c.gro = gro
	c.gso.Store(gso)
	for range o.Readers {
		st := c.newState()
		st.fn = st.recv
		c.readers <- st
	}
	c.writers.New = func() any {
		st := c.newState()
		st.fn = st.send
		return st
	}
	// bench-udp.sh greps "GSO <bool>, GRO <bool>": keep the two adjacent.
	c.logf("recvmmsg/sendmmsg, batch %d, GSO %v, GRO %v, rxq-ovfl %v", o.BatchSize, gso, gro, ovfl)
	return c, nil
}

// warned holds the kill-switch errors already logged: sockets are opened
// again on every rebind, and the environment does not change.
var warned sync.Map // of string (the error text) to struct{}

// killSwitch reports whether the kill switch env is on; a value that is
// not a boolean is ignored (off) and logged once per process.
func killSwitch(env string, logf lf.Func) bool {
	on, err := disabled(env)
	if err != nil {
		if _, dup := warned.LoadOrStore(err.Error(), struct{}{}); !dup {
			logf("batchconn: %v; ignoring", err)
		}
	}
	return on
}

// disabled reports whether the kill switch env is set to a true value.
// Unset and empty mean off; any other value that strconv.ParseBool does
// not take is an error.
func disabled(env string) (bool, error) {
	v := os.Getenv(env)
	if v == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean", env, v)
	}
	return on, nil
}

func (c *linuxConn) newState() *ioState {
	return &ioState{c: c, hdrs: make([]unix.Mmsghdr, c.batch), iovs: make([]unix.Iovec, c.batch),
		names: make([]unix.RawSockaddrInet6, c.batch), oob: make([]byte, c.batch*oobSize)}
}

func (c *linuxConn) LocalAddr() netip.AddrPort { return c.laddr }
func (c *linuxConn) Close() error              { return c.uc.Close() }

// Offload reports whether GSO and GRO are in use.
func (c *linuxConn) Offload() (gso, gro bool) { return c.gso.Load(), c.gro }

// RXQOverflows is the kernel's count of datagrams dropped because the
// socket's receive queue was full.
func (c *linuxConn) RXQOverflows() uint64 { return uint64(c.ovfl.Load()) }

// SplitDrops is the number of GRO segments dropped because they did not
// fit the read's slots (a malformed segment size).
func (c *linuxConn) SplitDrops() uint64 { return c.splits.Load() }

func (st *ioState) recv(fd uintptr) bool {
	for {
		st.n, st.errno = recvmmsg(fd, st.hdrs[st.lo:st.cnt])
		if st.errno != unix.EINTR {
			return st.errno != unix.EAGAIN
		}
	}
}

func (st *ioState) send(fd uintptr) bool {
	for {
		st.n, st.errno = sendmmsg(fd, st.hdrs[st.lo:st.cnt])
		if st.errno != unix.EINTR {
			return st.errno != unix.EAGAIN
		}
	}
}

// ReadBatch reads up to len(msgs) datagrams with one recvmmsg. With GRO a
// read lands in the last len(msgs)/MaxSegments slots and is split into
// the slots from 0 on (a copy within the caller's buffers).
func (c *linuxConn) ReadBatch(msgs []Msg) (int, error) {
	msgs = msgs[:min(len(msgs), c.batch)]
	if len(msgs) == 0 {
		return 0, nil
	}
	st := <-c.readers
	defer func() { c.readers <- st }()
	at := 0
	if c.gro && len(msgs) >= MaxSegments {
		at = len(msgs) - len(msgs)/MaxSegments
	}
	slots := msgs[at:]
	st.lo, st.cnt = 0, len(slots)
	for i := range slots {
		st.setRecv(i, slots[i].Buf)
	}
	if err := c.rc.Read(st.fn); err != nil {
		return 0, err
	}
	if st.errno != 0 {
		return 0, fmt.Errorf("batchconn: recvmmsg: %w", st.errno)
	}
	for i := range st.n {
		h := &st.hdrs[i]
		slots[i].N = int(h.Len)
		slots[i].Addr = decodeAddr(&st.names[i])
		c.noteOverflow(st.control(i))
	}
	if at == 0 {
		return st.n, nil
	}
	return c.split(msgs, at, st), nil
}

// split spreads the GRO reads in msgs[at:at+st.n] into msgs from index 0,
// one datagram per slot. A slot is written only when its own read was
// already split, so no unread datagram is overwritten; segments that do
// not fit (a malformed segment size) are dropped.
func (c *linuxConn) split(msgs []Msg, at int, st *ioState) int {
	n := 0
	for k := range st.n {
		i := at + k
		m := msgs[i]
		seg := groSize(st.control(k))
		if seg <= 0 {
			seg = m.N
		}
		start := 0
		for ; start < m.N && n <= i; start += seg {
			end := min(start+seg, m.N)
			msgs[n].N = copy(msgs[n].Buf, m.Buf[start:end])
			msgs[n].Addr = m.Addr
			n++
		}
		if start < m.N { // seg > 0 here: m.N > 0, and seg is m.N when it was 0
			c.splits.Add(uint64((m.N - start + seg - 1) / seg))
		}
	}
	return n
}

// setRecv points header i at buf, a name slot and a control slot. The
// kernel overwrites the lengths, so they are reset for every call.
func (st *ioState) setRecv(i int, buf []byte) {
	h := &st.hdrs[i]
	st.iovs[i].Base = unsafe.SliceData(buf)
	st.iovs[i].SetLen(len(buf))
	h.Hdr.Iov = &st.iovs[i]
	h.Hdr.SetIovlen(1)
	h.Hdr.Name = (*byte)(unsafe.Pointer(&st.names[i]))
	h.Hdr.Namelen = unix.SizeofSockaddrInet6
	h.Hdr.Control = &st.oob[i*oobSize]
	h.Hdr.SetControllen(oobSize)
	h.Hdr.Flags = 0
	h.Len = 0
}

func (st *ioState) control(i int) []byte {
	return st.oob[i*oobSize : i*oobSize+int(st.hdrs[i].Hdr.Controllen)]
}

// noteOverflow records the kernel's cumulative receive-queue drop counter.
func (c *linuxConn) noteOverflow(oob []byte) {
	if v, ok := cmsgData(oob, unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 4); ok {
		c.ovfl.Store(binary.NativeEndian.Uint32(v))
	}
}

// groSize is the segment size of a coalesced read, 0 if it is a single
// datagram.
func groSize(oob []byte) int {
	if v, ok := cmsgData(oob, unix.SOL_UDP, unix.UDP_GRO, 2); ok {
		return int(binary.NativeEndian.Uint16(v))
	}
	return 0
}

// cmsgData finds the control message level/typ with at least size bytes.
func cmsgData(oob []byte, level, typ int32, size int) ([]byte, bool) {
	for len(oob) >= unix.SizeofCmsghdr {
		h, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return nil, false
		}
		if h.Level == level && h.Type == typ && len(data) >= size {
			return data, true
		}
		oob = rest
	}
	return nil, false
}

// decodeAddr reads a source address without allocating; an IPv6 zone is
// dropped (link-local peers are never candidates).
func decodeAddr(sa *unix.RawSockaddrInet6) netip.AddrPort {
	port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
	if sa.Family == unix.AF_INET {
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port)
	}
	return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), port)
}

// encodeAddr writes ap as the socket family's sockaddr and returns its
// length.
func encodeAddr(sa *unix.RawSockaddrInet6, ap netip.AddrPort, v6 bool) uint32 {
	*sa = unix.RawSockaddrInet6{}
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:], ap.Port())
	if !v6 {
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		sa4.Family = unix.AF_INET
		sa4.Addr = ap.Addr().As4()
		return unix.SizeofSockaddrInet4
	}
	sa.Family = unix.AF_INET6
	sa.Addr = ap.Addr().As16()
	return unix.SizeofSockaddrInet6
}

// WriteBatch sends msgs with sendmmsg. With GSO, runs of datagrams to the
// same address with the same size (the last may be shorter) go out as one
// message with a UDP_SEGMENT size, gathered from their buffers without a
// copy. If the kernel refuses GSO with EIO (a NIC without checksum
// offload), GSO is turned off for the socket and the batch is resent.
func (c *linuxConn) WriteBatch(msgs []Msg) (int, error) {
	st := c.writers.Get().(*ioState)
	defer c.writers.Put(st)
	for sent := 0; sent < len(msgs); sent += c.batch {
		chunk := msgs[sent:min(len(msgs), sent+c.batch)]
		gso := c.gso.Load()
		err := c.write(st, chunk, gso)
		if gso && errors.Is(err, unix.EIO) {
			c.gso.Store(false)
			c.logf("kernel refused GSO (%v); sending without it", err)
			err = c.write(st, chunk, false)
		}
		if err != nil {
			return sent, err
		}
	}
	return len(msgs), nil
}

// write builds the headers for msgs and sends them all.
func (c *linuxConn) write(st *ioState, msgs []Msg, gso bool) error {
	v6 := c.laddr.Addr().Is6()
	st.cnt = 0
	for i := 0; i < len(msgs); {
		n := 1
		if gso {
			n = run(msgs[i:])
		}
		h := &st.hdrs[st.cnt]
		*h = unix.Mmsghdr{}
		for k := range n {
			st.iovs[i+k].Base = unsafe.SliceData(msgs[i+k].Buf)
			st.iovs[i+k].SetLen(len(msgs[i+k].Buf))
		}
		h.Hdr.Iov = &st.iovs[i]
		h.Hdr.SetIovlen(n)
		h.Hdr.Name = (*byte)(unsafe.Pointer(&st.names[st.cnt]))
		h.Hdr.Namelen = encodeAddr(&st.names[st.cnt], msgs[i].Addr, v6)
		if n > 1 {
			oob := st.oob[st.cnt*oobSize:]
			setSegment(oob, len(msgs[i].Buf))
			h.Hdr.Control = &oob[0]
			h.Hdr.SetControllen(unix.CmsgSpace(2))
		}
		st.cnt++
		i += n
	}
	for st.lo = 0; st.lo < st.cnt; st.lo += st.n {
		if err := c.rc.Write(st.fn); err != nil {
			return err
		}
		if st.errno != 0 {
			return fmt.Errorf("batchconn: sendmmsg: %w", st.errno)
		}
		if st.n <= 0 {
			return errors.New("batchconn: sendmmsg sent nothing")
		}
	}
	return nil
}

// run is how many datagrams from msgs[0] one GSO send can carry: the same
// address, each the size of the first except a shorter last one, at most
// MaxSegments and maxGSOPayload bytes.
func run(msgs []Msg) int {
	size, total := len(msgs[0].Buf), len(msgs[0].Buf)
	n := 1
	for n < len(msgs) && n < MaxSegments {
		m := msgs[n]
		if m.Addr != msgs[0].Addr || len(m.Buf) > size || total+len(m.Buf) > maxGSOPayload {
			break
		}
		total += len(m.Buf)
		n++
		if len(m.Buf) < size {
			break
		}
	}
	return n
}

// setSegment writes a UDP_SEGMENT control message with the segment size.
func setSegment(oob []byte, size int) {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(oob[unix.CmsgLen(0):], uint16(size))
}
