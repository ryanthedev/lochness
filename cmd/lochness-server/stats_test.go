package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/ryanthedev/lochness/internal/platform/clock"
	"github.com/ryanthedev/lochness/internal/server/adapters/cli"
	"github.com/ryanthedev/lochness/internal/server/core"
	"github.com/ryanthedev/lochness/internal/server/core/storetest"
)

// serve hands cli the control API's counters (httpapi's Counters), by
// field name, before Ready; the real relay and STUN responder satisfy
// cli's interfaces (checked at compile time by run).
func TestP5_DW_10_3_ServeHandsCounters(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var counters, linkCounters func() map[string]uint64
	svc := core.New(core.Deps{Store: storetest.NewMem(), Clock: clock.Real{}, Random: storetest.NewSeqRand(0)})
	err := serve(ctx, cli.ServeConfig{Listen: "127.0.0.1:0", Core: svc, DERP: http.NotFoundHandler(), Logf: t.Logf,
		OnCounters:     func(c func() map[string]uint64) { counters = c },
		OnLinkCounters: func(c func() map[string]uint64) { linkCounters = c },
		Ready: func(string) {
			if counters == nil || linkCounters == nil {
				t.Error("Ready before OnCounters or OnLinkCounters")
			}
			cancel()
		}})
	if err != nil {
		t.Fatal(err)
	}
	got := counters()
	if _, ok := got["RateLimited"]; len(got) != 12 || !ok {
		t.Fatalf("counters %v", got)
	}
	if got := linkCounters(); len(got) != 19 || got["relay_dials"] != 0 {
		t.Fatalf("link counters %v", got)
	}
}
