//go:build linux

package main

import (
	"context"
	"net"
	"syscall"
)

// tcpUserTimeoutMS caps how long Linux waits for an unacknowledged TCP segment
// before dropping a vanished mobile/airplane-mode client (30s vs ~15m default).
// Linux ABI constant TCP_USER_TIMEOUT == 18 (since kernel 2.6.37).
const (
	tcpUserTimeoutOpt = 18
	tcpUserTimeoutMS  = 30_000
)

func listenTCP(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, rc syscall.RawConn) error {
			_ = rc.Control(func(fd uintptr) { // drop: best-effort TCP_USER_TIMEOUT tuning
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeoutOpt, tcpUserTimeoutMS) // drop: best-effort
			})
			return nil
		},
	}
	// Go 1.24+ enables MPTCP by default on Linux listeners, and Linux's
	// mptcp_setsockopt_sol_tcp rejects TCP_USER_TIMEOUT with ENOPROTOOPT.
	lc.SetMultipathTCP(false)
	return lc.Listen(ctx, "tcp", addr)
}
