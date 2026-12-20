package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage: labdns [-listen ADDR] [-a ADDR]

Lab-only DNS responder: answers every A query arriving on the UDP ADDR
of -listen with the IPv4 address of -a (TTL 60), and every other query
with no records. Prints "labdns: listening on ADDR" once ready, then runs
until SIGINT or SIGTERM.

Exit codes: 0 stopped by a signal, 1 socket error, 2 usage error.

Flags:
`

// packetConn is the part of *net.UDPConn serve uses; tests inject faults.
type packetConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// listenUDP opens the responder's socket; tests replace it.
var listenUDP = func(addr netip.AddrPort) (packetConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("labdns", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "0.0.0.0:53", "UDP `ADDR` (ip:port) to answer on")
	answer := fs.String("a", "198.51.100.77", "IPv4 `ADDR` every A query gets")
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
	if fs.NArg() > 0 {
		say(stderr, "labdns: unknown argument %q\n", fs.Arg(0))
		return 2
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		say(stderr, "labdns: -listen: %v\n", err)
		return 2
	}
	a, err := netip.ParseAddr(*answer)
	if err != nil || !a.Is4() {
		say(stderr, "labdns: -a %q is not an IPv4 address\n", *answer)
		return 2
	}
	conn, err := listenUDP(addr)
	if err != nil {
		say(stderr, "labdns: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	say(stdout, "labdns: listening on %s\n", conn.LocalAddr())
	if err := serve(ctx, conn, a, stderr); err != nil {
		say(stderr, "labdns: %v\n", err)
		return 1
	}
	return 0
}

// serve answers queries on conn until ctx is done (nil) or a read fails
// (the error). It always closes conn. A packet that is not a one-question
// query is dropped; a failed reply is logged and serving goes on.
func serve(ctx context.Context, conn packetConn, a netip.Addr, logw io.Writer) error {
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		resp, ok := reply(buf[:n], a)
		if !ok {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(resp, from); err != nil {
			say(logw, "labdns: reply to %s: %v\n", from, err)
		}
	}
}

const (
	typeA   = 1
	classIN = 1
)

// reply is the answer to query q: its header with QR and RA set, its one
// question, and for an A question of class IN one A record (a pointer to
// the question's name) holding a; additional records (EDNS0) are dropped.
// false: q is not a query with exactly one uncompressed question.
func reply(q []byte, a netip.Addr) ([]byte, bool) {
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil, false
	}
	end := 12
	for end < len(q) && q[end] != 0 {
		if q[end]&0xc0 != 0 {
			return nil, false
		}
		end += 1 + int(q[end])
	}
	end += 5 // the root label, type and class
	if end > len(q) {
		return nil, false
	}
	resp := append([]byte{}, q[:end]...)
	resp[2] |= 0x80 // QR
	resp[3] = 0x80  // RA, NOERROR
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	if binary.BigEndian.Uint16(q[end-4:end-2]) == typeA && binary.BigEndian.Uint16(q[end-2:end]) == classIN {
		binary.BigEndian.PutUint16(resp[6:8], 1)
		a4 := a.As4()
		resp = append(resp, 0xc0, 12, 0, typeA, 0, classIN, 0, 0, 0, 60, 0, 4)
		resp = append(resp, a4[:]...)
	}
	return resp, true
}

// say prints one of labdns's own messages; a failed write to the
// terminal has nowhere left to be reported (labstun's say, copied: lab
// tools may not import internal/platform/cliflag).
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // drop: a message has nowhere left to report a failed write (see say)
}
