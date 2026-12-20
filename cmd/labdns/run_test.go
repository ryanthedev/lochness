package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// query is a DNS query for name (dotted, no trailing dot) of type typ,
// with an EDNS0 OPT record when opt.
func query(id uint16, name string, typ uint16, opt bool) []byte {
	q := []byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for l := range strings.SplitSeq(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	q = append(q, 0, byte(typ>>8), byte(typ), 0, classIN)
	if opt {
		q[11] = 1
		q = append(q, 0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	return q
}

// The lab resolver answers an A query with -a, AAAA with no records,
// drops what is not a one-question query, and exits 0 on SIGTERM.
func TestAnswers(t *testing.T) {
	pr, pw := io.Pipe()
	var errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		defer pw.Close()
		done <- run([]string{"-listen", "127.0.0.1:0", "-a", "192.0.2.77"}, pw, &errOut)
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	go io.Copy(io.Discard, pr)
	if err != nil || !strings.HasPrefix(line, "labdns: listening on ") {
		t.Fatalf("first line %q, %v", line, err)
	}
	addr := strings.TrimSpace(strings.TrimPrefix(line, "labdns: listening on "))
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := func(q []byte) []byte {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write(q); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 512)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	c.Write([]byte{1, 2, 3}) // dropped
	a := ask(query(7, "example.test", typeA, true))
	q := query(7, "example.test", typeA, false)
	if !bytes.Equal(a[:2], q[:2]) || a[2]&0x80 == 0 || a[7] != 1 || a[11] != 0 || !bytes.HasSuffix(a, []byte{0, 4, 192, 0, 2, 77}) || !bytes.Equal(a[12:len(q)], q[12:]) {
		t.Fatalf("A answer %x", a)
	}
	if aaaa := ask(query(8, "example.test", 28, false)); aaaa[7] != 0 || len(aaaa) != len(query(8, "example.test", 28, false)) {
		t.Fatalf("AAAA answer %x", aaaa)
	}
	syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d, %s", code, errOut.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no exit after SIGTERM")
	}
}

func TestReplyRefuses(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.77")
	good := query(1, "a.b", typeA, false)
	resp := append([]byte{}, good...)
	resp[2] |= 0x80
	two := append([]byte{}, good...)
	two[5] = 2
	ptr := append(append([]byte{}, good[:12]...), 0xc0, 12, 0, 1, 0, 1)
	for name, q := range map[string][]byte{"short": good[:11], "response": resp, "two questions": two, "pointer": ptr,
		"cut name": good[:14], "cut type": good[:len(good)-1]} {
		if _, ok := reply(q, a); ok {
			t.Errorf("%s answered", name)
		}
	}
	if r, ok := reply(query(1, "a.b", typeA, false)[:len(good)-2], a); ok {
		t.Errorf("no class answered %x", r)
	}
	// Another class: no record.
	ch := query(1, "a.b", typeA, false)
	ch[len(ch)-1] = 3
	if r, ok := reply(ch, a); !ok || r[7] != 0 {
		t.Fatalf("CHAOS A: %x %v", r, ok)
	}
}

func TestHelpAndUsageErrors(t *testing.T) {
	if code, _, errOut := runCapture("-h"); code != 0 || !strings.Contains(errOut, "Lab-only DNS responder") {
		t.Fatalf("help: %d %q", code, errOut)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-bogus"}, "flag provided but not defined"},
		{[]string{"extra"}, `unknown argument "extra"`},
		{[]string{"-listen", "nope"}, "-listen:"},
		{[]string{"-a", "fd00::1"}, `-a "fd00::1" is not an IPv4 address`},
		{[]string{"-a", "x"}, `-a "x" is not an IPv4 address`},
	} {
		if code, out, errOut := runCapture(tc.args...); code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errOut)
		}
	}
}

func TestListenErrorExits1(t *testing.T) {
	taken, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if code, out, errOut := runCapture("-listen", taken.LocalAddr().String()); code != 1 || out != "" || !strings.Contains(errOut, "address already in use") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

var errFake = errors.New("fake socket error")

type fakeConn struct {
	reads    [][]byte
	writeErr error
	writes   int
	closed   bool
}

func (c *fakeConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(c.reads) == 0 {
		return 0, netip.AddrPort{}, errFake
	}
	n := copy(b, c.reads[0])
	c.reads = c.reads[1:]
	return n, netip.MustParseAddrPort("192.0.2.7:4242"), nil
}

func (c *fakeConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	c.writes++
	return len(b), c.writeErr
}

func (c *fakeConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (c *fakeConn) Close() error        { c.closed = true; return nil }

// A read error that is not a shutdown exits 1; a failed reply is logged
// and serving goes on.
func TestServeErrors(t *testing.T) {
	conn := &fakeConn{reads: [][]byte{query(1, "x", typeA, false)}, writeErr: errFake}
	orig := listenUDP
	t.Cleanup(func() { listenUDP = orig })
	listenUDP = func(netip.AddrPort) (packetConn, error) { return conn, nil }
	code, out, errOut := runCapture("-listen", "127.0.0.1:53")
	if code != 1 || !strings.Contains(out, "listening on 127.0.0.1:53") || !strings.Contains(errOut, "labdns: reply to 192.0.2.7:4242: "+errFake.Error()) ||
		!strings.Contains(errOut, "labdns: "+errFake.Error()) || conn.writes != 1 || !conn.closed {
		t.Fatalf("exit %d, stdout %q, stderr %q, %+v", code, out, errOut, conn)
	}
	if err := serve(context.Background(), &fakeConn{}, netip.MustParseAddr("192.0.2.1"), io.Discard); !errors.Is(err, errFake) {
		t.Fatal(err)
	}
}
