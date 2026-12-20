package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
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

// DW-2.2: labstun answers a binding request with the sender's address,
// ignores non-STUN packets, and exits 0 on SIGINT.
func TestDW_2_2_AnswersBindingRequests(t *testing.T) {
	pr, pw := io.Pipe()
	var errOut bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run([]string{"-listen", "127.0.0.1:0"}, pw, &errOut) }()

	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, pr) // later writes never block
	addrText, ok := strings.CutPrefix(strings.TrimSpace(line), "labstun: listening on ")
	if !ok {
		t.Fatalf("first line %q", line)
	}
	server := netip.MustParseAddrPort(addrText)

	client, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.WriteToUDPAddrPort([]byte("not stun"), server); err != nil {
		t.Fatal(err)
	}
	txID := stun.NewTxID()
	if _, err := client.WriteToUDPAddrPort(stun.Request(txID), server); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, from, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	gotTx, mapped, err := stun.ParseResponse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if from != server || gotTx != txID || mapped != client.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("reply from %v tx %x mapped %v; want from %v tx %x mapped %v",
			from, gotTx, mapped, server, txID, client.LocalAddr())
	}

	p, _ := os.FindProcess(os.Getpid())
	if err := p.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("exit %d, stderr %q", code, errOut.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop on SIGINT")
	}
}

func TestHelpAndUsageErrors(t *testing.T) {
	if code, _, errOut := runCapture("--help"); code != 0 || !strings.Contains(errOut, "usage: labstun") {
		t.Fatalf("--help: exit %d, stderr %q", code, errOut)
	}
	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag": {[]string{"-bogus"}, "flag provided but not defined"},
		"extra arg":    {[]string{"x"}, `unknown argument "x"`},
		"bad listen":   {[]string{"-listen", "localhost:3478"}, "-listen:"},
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

func TestListenErrorExits1(t *testing.T) {
	taken, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	code, out, errOut := runCapture("-listen", taken.LocalAddr().String())
	if code != 1 || out != "" || !strings.Contains(errOut, "address already in use") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

var errFake = errors.New("fake socket error")

// fakeConn replays reads in order, then fails every read with errFake.
type fakeConn struct {
	reads    [][]byte
	from     netip.AddrPort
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
	return n, c.from, nil
}

func (c *fakeConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	c.writes++
	return len(b), c.writeErr
}

func (c *fakeConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3478} }
func (c *fakeConn) Close() error        { c.closed = true; return nil }

// A read error that is not a shutdown ends run with exit 1.
func TestServeReadErrorExits1(t *testing.T) {
	conn := &fakeConn{}
	orig := listenUDP
	t.Cleanup(func() { listenUDP = orig })
	listenUDP = func(netip.AddrPort) (packetConn, error) { return conn, nil }
	code, out, errOut := runCapture("-listen", "127.0.0.1:3478")
	if code != 1 || !strings.Contains(out, "listening on 127.0.0.1:3478") || !strings.Contains(errOut, errFake.Error()) {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if !conn.closed {
		t.Fatal("conn not closed")
	}
}

// A reply that fails to send is logged and serving continues; IPv4-mapped
// senders are answered with their plain IPv4 address.
func TestServeLogsFailedReply(t *testing.T) {
	conn := &fakeConn{
		reads:    [][]byte{stun.Request(stun.NewTxID()), stun.Request(stun.NewTxID())},
		from:     netip.MustParseAddrPort("[::ffff:192.0.2.7]:4242"),
		writeErr: errFake,
	}
	var log bytes.Buffer
	err := serve(context.Background(), conn, &log)
	if !errors.Is(err, errFake) || conn.writes != 2 {
		t.Fatalf("serve = %v after %d writes", err, conn.writes)
	}
	if want := "labstun: reply to 192.0.2.7:4242: " + errFake.Error(); !strings.Contains(log.String(), want) {
		t.Fatalf("log %q lacks %q", log.String(), want)
	}
}
