package main

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/stun"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func addrOf(c *net.UDPConn) netip.AddrPort { return c.LocalAddr().(*net.UDPAddr).AddrPort() }

// responder is a test STUN server on loopback. It ignores the first drop
// requests and reports mangle(sender) as the mapped address, so a test can
// fake an endpoint-dependent NAT.
func responder(t *testing.T, drop int, mangle func(netip.AddrPort) netip.AddrPort) netip.AddrPort {
	t.Helper()
	c := listenLoopback(t)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			txID, err := stun.ParseBindingRequest(buf[:n])
			if err != nil {
				continue
			}
			if drop > 0 {
				drop--
				continue
			}
			c.WriteToUDPAddrPort(stun.Response(txID, mangle(from)), from)
		}
	}()
	return addrOf(c)
}

func honest(a netip.AddrPort) netip.AddrPort { return a }

// DW-2.2: two responders that see the same mapped address mean EIM.
func TestDW_2_2_SameMappingIsEIM(t *testing.T) {
	a, b := responder(t, 0, honest), responder(t, 0, honest)
	code, out, errOut := runCapture("-listen", "127.0.0.1:0", a.String(), b.String())
	if code != 0 || out != "EIM\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, s := range []netip.AddrPort{a, b} {
		if !strings.Contains(errOut, "labnat: "+s.String()+" mapped 127.0.0.1:") {
			t.Errorf("stderr lacks mapping from %v:\n%s", s, errOut)
		}
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

// A result that cannot be printed exits 1, and says why.
func TestResultWriteFails(t *testing.T) {
	a, b := responder(t, 0, honest), responder(t, 0, honest)
	var errOut bytes.Buffer
	code := run([]string{"-listen", "127.0.0.1:0", a.String(), b.String()}, failingWriter{}, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "labnat: printing the result: stdout closed") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

// DW-2.2: responders that see different mapped ports mean EDM.
func TestDW_2_2_DifferentMappingIsEDM(t *testing.T) {
	a := responder(t, 0, honest)
	b := responder(t, 0, func(x netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(x.Addr(), x.Port()+1) })
	code, out, errOut := runCapture("-listen", "127.0.0.1:0", a.String(), b.String())
	if code != 0 || out != "EDM\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// A lost request is retried.
func TestRetriesAfterLostReply(t *testing.T) {
	a, b := responder(t, 1, honest), responder(t, 2, honest)
	code, out, errOut := runCapture("-listen", "127.0.0.1:0", "-timeout", "100ms", "-tries", "3", a.String(), b.String())
	if code != 0 || out != "EIM\n" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// DW-2.2: a server that never answers (the blocked topology) exits with
// the distinct no-reply code 3.
func TestDW_2_2_NoReplyExits3(t *testing.T) {
	a := responder(t, 0, honest)
	silent := addrOf(listenLoopback(t))
	code, out, errOut := runCapture("-listen", "127.0.0.1:0", "-timeout", "50ms", "-tries", "2", a.String(), silent.String())
	if code != exitNoReply || out != "" || !strings.Contains(errOut, "no STUN reply from "+silent.String()+" after 2 tries") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// A socket error other than a timeout exits 1 (an IPv6 server from an
// IPv4 socket cannot be sent to).
func TestSendErrorExits1(t *testing.T) {
	a := responder(t, 0, honest)
	code, out, errOut := runCapture("-listen", "127.0.0.1:0", a.String(), "[::1]:3478")
	if code != 1 || out != "" || !strings.Contains(errOut, "non-IPv4 address") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestListenErrorExits1(t *testing.T) {
	taken := listenLoopback(t)
	code, _, errOut := runCapture("-listen", addrOf(taken).String(), "127.0.0.1:1", "127.0.0.1:2")
	if code != 1 || !strings.Contains(errOut, "address already in use") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestHelpAndUsageErrors(t *testing.T) {
	if code, _, errOut := runCapture("--help"); code != 0 || !strings.Contains(errOut, "usage: labnat") {
		t.Fatalf("--help: exit %d, stderr %q", code, errOut)
	}
	ok := []string{"127.0.0.1:1", "127.0.0.1:2"}
	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag": {[]string{"-bogus"}, "flag provided but not defined"},
		"no servers":   {nil, "need at least two SERVER addresses, got 0"},
		"one server":   {ok[:1], "got 1"},
		"zero timeout": {append([]string{"-timeout", "0s"}, ok...), "-timeout must be positive"},
		"zero tries":   {append([]string{"-tries", "0"}, ok...), "-tries at least 1"},
		"bad listen":   {append([]string{"-listen", "nowhere"}, ok...), "-listen:"},
		"bad server":   {[]string{"127.0.0.1:1", "stun.example:3478"}, "SERVER:"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 2 and %q", code, out, errOut, tc.want)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	p := func(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
	cases := []struct {
		mapped []netip.AddrPort
		want   string
	}{
		{[]netip.AddrPort{p("192.0.2.1:5"), p("192.0.2.1:5")}, "EIM"},
		{[]netip.AddrPort{p("192.0.2.1:5"), p("192.0.2.1:5"), p("192.0.2.1:5")}, "EIM"},
		{[]netip.AddrPort{p("192.0.2.1:5"), p("192.0.2.1:6")}, "EDM"},
		{[]netip.AddrPort{p("192.0.2.1:5"), p("192.0.2.2:5")}, "EDM"},
		{[]netip.AddrPort{p("192.0.2.1:5"), p("192.0.2.1:5"), p("192.0.2.1:6")}, "EDM"},
	}
	for _, tc := range cases {
		if got := classify(tc.mapped); got != tc.want {
			t.Errorf("classify(%v) = %s, want %s", tc.mapped, got, tc.want)
		}
	}
}

var errFake = errors.New("fake socket error")

// scriptConn answers each read with the next step, given the last request
// written (so a step can echo or alter its transaction ID).
type scriptConn struct {
	steps       []func(req []byte) ([]byte, netip.AddrPort, error)
	lastReq     []byte
	writeErr    error
	deadlineErr error
}

func (c *scriptConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	c.lastReq = append([]byte(nil), b...)
	return len(b), c.writeErr
}

func (c *scriptConn) SetReadDeadline(time.Time) error { return c.deadlineErr }

func (c *scriptConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if len(c.steps) == 0 {
		return 0, netip.AddrPort{}, os.ErrDeadlineExceeded
	}
	step := c.steps[0]
	c.steps = c.steps[1:]
	pkt, from, err := step(c.lastReq)
	return copy(b, pkt), from, err
}

// Packets from another source, non-STUN packets and responses to another
// transaction are skipped; an IPv4-mapped source and mapped address are
// compared and returned unmapped.
func TestBindSkipsForeignPackets(t *testing.T) {
	srv := netip.MustParseAddrPort("192.0.2.1:3478")
	mappedSrv := netip.MustParseAddrPort("[::ffff:192.0.2.1]:3478")
	other := netip.MustParseAddrPort("192.0.2.9:3478")
	want := netip.MustParseAddrPort("198.51.100.7:40000")
	reply := func(req []byte, to netip.AddrPort) []byte {
		txID, err := stun.ParseBindingRequest(req)
		if err != nil {
			t.Fatal(err)
		}
		return stun.Response(txID, to)
	}
	conn := &scriptConn{steps: []func([]byte) ([]byte, netip.AddrPort, error){
		func(req []byte) ([]byte, netip.AddrPort, error) { return reply(req, other), other, nil },
		func([]byte) ([]byte, netip.AddrPort, error) { return []byte("garbage"), srv, nil },
		func([]byte) ([]byte, netip.AddrPort, error) { return stun.Response(stun.NewTxID(), other), srv, nil },
		func(req []byte) ([]byte, netip.AddrPort, error) {
			return reply(req, netip.MustParseAddrPort("[::ffff:198.51.100.7]:40000")), mappedSrv, nil
		},
	}}
	got, err := bind(conn, srv, time.Second, 1)
	if err != nil || got != want {
		t.Fatalf("bind = %v, %v; want %v", got, err, want)
	}
}

func TestBindSocketErrors(t *testing.T) {
	srv := netip.MustParseAddrPort("192.0.2.1:3478")
	failRead := func([]byte) ([]byte, netip.AddrPort, error) { return nil, netip.AddrPort{}, errFake }
	cases := map[string]*scriptConn{
		"write":    {writeErr: errFake},
		"deadline": {deadlineErr: errFake},
		"read":     {steps: []func([]byte) ([]byte, netip.AddrPort, error){failRead}},
	}
	for name, conn := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := bind(conn, srv, time.Second, 2); !errors.Is(err, errFake) {
				t.Fatalf("bind error %v, want %v", err, errFake)
			}
		})
	}
}
