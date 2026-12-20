package main

import (
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// link accept's dial is the link channel's Accept, through its guard:
// a loopback URL is refused unless allowed.
func TestP7_2_LinkAcceptDial(t *testing.T) {
	inv := wire.LinkInvite{ServerKey: tskey.FromMachine(key.NewMachine().Public()), URL: "http://127.0.0.1:1"}
	if _, err := linkAccept(t.Context(), key.NewMachine(), false, inv, wire.LinkAcceptRequest{}); err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("guarded: %v", err)
	}
	if _, err := linkAccept(t.Context(), key.NewMachine(), true, inv, wire.LinkAcceptRequest{}); err == nil || strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("allowed: %v", err)
	}
}
