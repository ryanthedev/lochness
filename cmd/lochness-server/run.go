package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/netip"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/keyfile"
	"github.com/ryanthedev/lochness/internal/server/adapters/adminapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/cli"
	"github.com/ryanthedev/lochness/internal/server/adapters/derprelay"
	"github.com/ryanthedev/lochness/internal/server/adapters/httpapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/linkapi"
	"github.com/ryanthedev/lochness/internal/server/adapters/sqlite"
	"github.com/ryanthedev/lochness/internal/server/adapters/stunserver"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// run is the whole program; main only maps its result to the exit code.
// It wires the command line to the SQLite store, the key files, the HTTP
// control API, the embedded DERP relay, the STUN responder and the link
// channel (link accept's dial).
func run(args []string, stdout, stderr io.Writer) int {
	return cli.Run(args, stdout, stderr, cli.Deps{OpenStore: openStore, OpenStoreCurrent: openStoreCurrent, LoadKey: keyfile.LoadOrCreateMachine,
		LoadDERPKey: keyfile.LoadOrCreateNode, NewRelay: newRelay, ListenSTUN: listenSTUN, Serve: serve, ParseAdminAddr: parseAdminAddr,
		LinkAccept: linkAccept})
}

// linkAccept is link accept's dial: the accepter's side of an invite over
// the link channel, with k as this server's link key.
func linkAccept(ctx context.Context, k key.MachinePrivate, allowPrivate bool, inv wire.LinkInvite, req wire.LinkAcceptRequest) (wire.LinkAcceptResponse, error) {
	return linkapi.New(linkapi.Options{Key: k, AllowPrivate: allowPrivate}).Accept(ctx, inv, req)
}

func parseAdminAddr(s string, withTLS bool) (network, address string, err error) {
	a, err := adminapi.ParseListenAddr(s, withTLS)
	return a.Network, a.Address, err
}

// listenSTUN returns a nil interface on failure (not a nil *stunserver.Server).
func listenSTUN(addr netip.AddrPort, logf func(string, ...any)) (cli.STUN, error) {
	s, err := stunserver.New(stunserver.Options{Addr: addr, Logf: logf})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// openStore returns a nil interface on failure (not a nil *sqlite.Store).
func openStore(path string) (core.Store, error) {
	s, err := sqlite.Open(path)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// openStoreCurrent returns a nil interface on failure, as openStore.
func openStoreCurrent(path string) (core.Store, error) {
	s, err := sqlite.OpenCurrent(path)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// newRelay returns a nil interface on failure (not a nil *derprelay.Relay).
func newRelay(k key.NodePrivate, admit func(context.Context, keys.NodePublic) bool, maxConns int, logf func(string, ...any)) (cli.Relay, error) {
	r, err := derprelay.New(derprelay.Options{Key: k, Admit: admit, MaxConns: maxConns, Logf: logf})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// serve listens on cfg.Listen and serves the control API, and the DERP
// relay at /derp and the link channel at /link (plan 7) on the same
// listener (under the same per-IP rate limit), until ctx is done, with
// the admin API on its own listener when cfg names one; it also runs the
// link dialers. It hands the control API's and the link channel's
// counters to cli's stats line through cfg.OnCounters and
// cfg.OnLinkCounters.
func serve(ctx context.Context, cfg cli.ServeConfig) error {
	var tlsConfig *tls.Config // nil: plain HTTP
	if cfg.TLSCert != "" {
		certs, err := httpapi.LoadCertFiles(cfg.TLSCert, cfg.TLSKey, nil, cfg.Logf)
		if err != nil {
			return err
		}
		tlsConfig = certs.TLSConfig()
	}
	if cfg.AdminNetwork != "" {
		aln, err := adminapi.Listen(adminapi.Addr{Network: cfg.AdminNetwork, Address: cfg.AdminAddress}, tlsConfig)
		if err != nil {
			return fmt.Errorf("admin API: %w", err)
		}
		actx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- adminapi.New(cfg.Core, cfg.Logf).Serve(actx, aln) }()
		defer lf.Close(cfg.Logf, "admin API", closeFunc(func() error { stop(); return <-done }))
		cfg.Logf("admin API on %s %s", cfg.AdminNetwork, aln.Addr())
	}
	ln, err := listenTCP(ctx, cfg.Listen)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	srv := httpapi.New(httpapi.Options{Core: cfg.Core, Key: cfg.Key, PerIPRate: cfg.PerIPRate, MaxConns: cfg.MaxConns, Logf: cfg.Logf})
	srv.Handle("/derp", cfg.DERP)
	link := linkapi.New(linkapi.Options{Core: cfg.Core, Key: cfg.Key, Logf: cfg.Logf, AllowPrivate: cfg.LinkAllowPrivate, Relay: cfg.LinkRelay})
	srv.Handle("POST "+wire.LinkPath, link)
	lctx, stopLinks := context.WithCancel(ctx)
	dialing := make(chan struct{})
	go func() {
		defer close(dialing)
		link.Run(lctx)
	}()
	defer lf.Close(cfg.Logf, "link channel", closeFunc(func() error { stopLinks(); <-dialing; return link.Close() }))
	cfg.OnCounters(srv.Counters)
	cfg.OnLinkCounters(link.Counters)
	cfg.Ready(ln.Addr().String())
	return srv.Serve(ctx, ln)
}

// closeFunc is a func as an io.Closer.
type closeFunc func() error

func (f closeFunc) Close() error { return f() }
