package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"tailscale.com/net/stun"
)

const usage = `usage: labstun [-listen ADDR]

Lab-only STUN responder: answers every STUN binding request arriving on
ADDR with the sender's address as seen here. Bind it to one internet IP
(not a wildcard), so replies leave from the address the request went to.
Prints "labstun: listening on ADDR" once ready, then runs until SIGINT or
SIGTERM.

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

// listen opens the responder's socket; tests replace it to inject faults.
var listenUDP = func(addr netip.AddrPort) (packetConn, error) {
	return net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("labstun", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "0.0.0.0:3478", "UDP `ADDR` (ip:port) to answer on")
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
		say(stderr, "labstun: unknown argument %q\n", fs.Arg(0))
		return 2
	}
	addr, err := netip.ParseAddrPort(*listen)
	if err != nil {
		say(stderr, "labstun: -listen: %v\n", err)
		return 2
	}
	conn, err := listenUDP(addr)
	if err != nil {
		say(stderr, "labstun: %v\n", err)
		return 1
	}
	// Signals are caught before "listening" is printed, so a scenario (or
	// test) that waits for that line can always stop us cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	say(stdout, "labstun: listening on %s\n", conn.LocalAddr())
	if err := serve(ctx, conn, stderr); err != nil {
		say(stderr, "labstun: %v\n", err)
		return 1
	}
	return 0
}

// serve answers binding requests on conn until ctx is done (nil) or a read
// fails (the error). It always closes conn. Packets that are not binding
// requests are dropped; a failed reply is logged and serving goes on.
func serve(ctx context.Context, conn packetConn, logw io.Writer) error {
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
		txID, err := stun.ParseBindingRequest(buf[:n])
		if err != nil {
			continue // not a binding request: lab noise, nothing to answer
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if _, err := conn.WriteToUDPAddrPort(stun.Response(txID, from), from); err != nil {
			say(logw, "labstun: reply to %s: %v\n", from, err)
		}
	}
}

// say prints one of labstun's own messages. A failed write to the terminal
// has nowhere left to be reported and the exit code still says how the
// run ended, so its error is dropped here, the one place. (A lab tool
// may not import internal/platform/cliflag, whose Say this mirrors.)
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // drop: a message has nowhere left to report a failed write (see say)
}
