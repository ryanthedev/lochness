package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"tailscale.com/net/stun"
)

const usage = `usage: labnat [flags] SERVER SERVER...

Lab-only NAT classifier. From one UDP socket it sends a STUN binding
request to each SERVER (ip:port; at least two, e.g. labstun on two
internet IPs) and prints EIM when every server saw the same mapped address
(endpoint-independent mapping) or EDM when they differ (endpoint-dependent
mapping). Each server's mapped address goes to stderr.

Exit codes: 0 classified, 1 socket error, 2 usage error, 3 a server never
answered (UDP blocked or responder down).

Flags:
`

// Exit codes beyond the usual 0/1/2.
const exitNoReply = 3

// errNoReply marks a server that never answered within the tries.
var errNoReply = errors.New("no STUN reply")

// packetConn is the part of *net.UDPConn the query uses; tests inject faults.
type packetConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	SetReadDeadline(t time.Time) error
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("labnat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "0.0.0.0:0", "local UDP `ADDR` (ip:port) of the one socket")
	timeout := fs.Duration("timeout", time.Second, "how long to wait for each reply")
	tries := fs.Int("tries", 3, "requests per server before giving up")
	fs.Usage = func() {
		say(fs.Output(), "%s", usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	usageErr := func(format string, a ...any) int {
		say(stderr, "labnat: "+format+"\n", a...)
		return 2
	}
	if fs.NArg() < 2 {
		return usageErr("need at least two SERVER addresses, got %d", fs.NArg())
	}
	if *timeout <= 0 || *tries < 1 {
		return usageErr("-timeout must be positive and -tries at least 1")
	}
	laddr, err := parseAddr(*listen)
	if err != nil {
		return usageErr("-listen: %v", err)
	}
	servers := make([]netip.AddrPort, fs.NArg())
	for i, a := range fs.Args() {
		if servers[i], err = parseAddr(a); err != nil {
			return usageErr("SERVER: %v", err)
		}
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(laddr))
	if err != nil {
		say(stderr, "labnat: %v\n", err)
		return 1
	}
	defer conn.Close()
	mapped, err := query(conn, servers, *timeout, *tries)
	if err != nil {
		say(stderr, "labnat: %v\n", err)
		if errors.Is(err, errNoReply) {
			return exitNoReply
		}
		return 1
	}
	for i, m := range mapped {
		say(stderr, "labnat: %s mapped %s\n", servers[i], m)
	}
	if _, err := fmt.Fprintln(stdout, classify(mapped)); err != nil {
		say(stderr, "labnat: printing the result: %v\n", err)
		return 1
	}
	return 0
}

func parseAddr(s string) (netip.AddrPort, error) {
	a, err := netip.ParseAddrPort(s)
	return unmap(a), err
}

func unmap(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

// classify names the mapping behaviour: EIM when every server saw the same
// mapped address, EDM otherwise.
func classify(mapped []netip.AddrPort) string {
	for _, m := range mapped[1:] {
		if m != mapped[0] {
			return "EDM"
		}
	}
	return "EIM"
}

// query asks each server in turn, all from conn, and returns the mapped
// address each one reported.
func query(conn packetConn, servers []netip.AddrPort, timeout time.Duration, tries int) ([]netip.AddrPort, error) {
	mapped := make([]netip.AddrPort, len(servers))
	for i, srv := range servers {
		m, err := bind(conn, srv, timeout, tries)
		if err != nil {
			return nil, err
		}
		mapped[i] = m
	}
	return mapped, nil
}

// bind sends up to tries binding requests to srv, waiting timeout for each,
// and returns the mapped address of the first matching response. Packets
// from other sources, non-STUN packets and responses to another (older)
// transaction are ignored.
func bind(conn packetConn, srv netip.AddrPort, timeout time.Duration, tries int) (netip.AddrPort, error) {
	buf := make([]byte, 1500)
	for range tries {
		txID := stun.NewTxID()
		if _, err := conn.WriteToUDPAddrPort(stun.Request(txID), srv); err != nil {
			return netip.AddrPort{}, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return netip.AddrPort{}, err
		}
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break // next try
			}
			if err != nil {
				return netip.AddrPort{}, err
			}
			if unmap(from) != srv {
				continue
			}
			got, addr, err := stun.ParseResponse(buf[:n])
			if err != nil || got != txID {
				continue
			}
			return unmap(addr), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("%w from %s after %d tries", errNoReply, srv, tries)
}

// say prints one of labnat's own messages. A failed write to the terminal
// has nowhere left to be reported and the exit code still says how the
// run ended, so its error is dropped here, the one place. (A lab tool
// may not import internal/platform/cliflag, whose Say this mirrors.)
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // drop: a message has nowhere left to report a failed write (see say)
}
