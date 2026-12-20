package wgdevice

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ryanthedev/lochness/internal/node/core"
)

// Plan 8 Test Plan, dirty (review of phases 3-4): an exit peer, whose
// allowed IPs take every address (its exit offer), cannot send from
// another node's overlay address: wireguard-go drops an inbound packet
// whose source its allowed IPs map to another peer, so mesh SSH, which
// knows a caller by its exact source (core.SSHAuthorizer), never sees the
// spoof. The exit peer's own source still arrives.
func TestP8_ExitPeerCannotSpoofAnotherNode(t *testing.T) {
	target := newMeshNode(t, "100.64.0.1/32")
	exit := newMeshNode(t, "100.64.0.3/32", "100.64.0.2/32") // also holds the granted node's address: the spoof
	granted := newMeshNode(t, "100.64.0.2/32")
	ep := exit.asPeer()
	ep.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("0.0.0.0/0")} // the exit offer
	target.cfg.Peers = []core.PeerConfig{ep, granted.asPeer()}
	target.apply()
	exit.cfg.Peers = []core.PeerConfig{target.asPeer()}
	exit.apply()

	ln, err := target.stack.Net().ListenUDPAddrPort(netip.MustParseAddrPort("100.64.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan netip.AddrPort, 16)
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := ln.ReadFrom(buf)
			if err != nil {
				return
			}
			got <- from.(*net.UDPAddr).AddrPort()
		}
	}()
	send := func(src string) bool {
		c, err := exit.stack.Net().DialUDPAddrPort(netip.MustParseAddrPort(src), netip.MustParseAddrPort("100.64.0.1:9"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		for range 10 { // the first packets wait for the handshake
			c.Write([]byte("x"))
			select {
			case from := <-got:
				if from.Addr() != netip.MustParseAddrPort(src).Addr() {
					t.Fatalf("sent from %s, arrived from %v", src, from)
				}
				return true
			case <-time.After(300 * time.Millisecond):
			}
		}
		return false
	}
	if !send("100.64.0.3:4000") {
		t.Fatal("the exit peer's own source did not arrive")
	}
	if send("100.64.0.2:4000") {
		t.Fatal("the exit peer's packet from the granted node's address arrived")
	}
}
