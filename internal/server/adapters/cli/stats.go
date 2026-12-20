package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	kclock "github.com/ryanthedev/lochness/internal/kernel/clock"
	"github.com/ryanthedev/lochness/internal/server/core"
)

// statsEvery is how often serve logs the counters that changed.
const statsEvery = 60 * time.Second

// activity are the counters of normal work: netmaps built and written,
// keepalives written, STUN requests answered, frames and bytes relayed
// over links, and disco dropped on relay-only links (every awake pair
// across one sends some: the drop is the setting at work, not a fault).
// They rise every minute
// on a healthy server, so they never start a stats line on their own;
// they are printed in a line that another counter's change started.
// Every other counter is failure- or refusal-class, so a new one is
// printed by default.
var activity = map[string]bool{"hub.Builds": true, "hub.Pushes": true, "hub.KeepAlives": true, "stun.Answered": true,
	"derp.PacketsSent": true, "derp.BytesSent": true,
	"derp.LinkOut": true, "derp.LinkOutBytes": true, "derp.LinkIn": true, "derp.LinkInBytes": true,
	"derp.LinkDisco": true, "derp.LinkOutDisco": true}

// failureChanged reports whether a counter that is not activity changed
// from prev to now (a name missing from prev counts as 0).
func failureChanged(prev, now map[string]uint64) bool {
	for name, n := range now {
		if !activity[name] && n != prev[name] {
			return true
		}
	}
	return false
}

// statsLine is the stats line for counters that went from prev to now:
// "stats: " then, in name order, "+Name=delta" for each counter that rose
// and "Name=N" for each that fell (a reset, never an unsigned underflow).
// It is "" when nothing changed. A name missing from prev counts as 0.
func statsLine(prev, now map[string]uint64) string {
	var parts []string
	for _, name := range slices.Sorted(maps.Keys(now)) {
		switch p, n := prev[name], now[name]; {
		case n > p:
			parts = append(parts, fmt.Sprintf("+%s=%d", name, n-p))
		case n < p:
			parts = append(parts, fmt.Sprintf("%s=%d", name, n))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "stats: " + strings.Join(parts, " ")
}

// hubCounters are the counters of h by name. Streams (open now) is a
// gauge, not a counter, so it is left out.
func hubCounters(h core.HubStats) map[string]uint64 {
	return map[string]uint64{"Builds": h.Builds, "Pushes": h.Pushes, "KeepAlives": h.KeepAlives,
		"Backpressure": h.Backpressure, "Evictions": h.Evictions, "StreamsRefused": h.StreamsRefused}
}

// statsLogger logs statsLine every statsEvery over the counters of its
// sources, each name prefixed with its source's ("derp.Full"), until
// stop, on the ticks where a failure- or refusal-class counter changed
// (failureChanged). Each tick measures from the tick before, logged or
// not. Sources may be added while it runs.
type statsLogger struct {
	logf func(format string, args ...any)

	mu      sync.Mutex
	sources map[string]func() map[string]uint64 // by prefix
	last    map[string]uint64
	timer   kclock.Timer
	stopped bool // no tick logs or re-arms after stop
}

func startStats(c kclock.Clock, logf func(format string, args ...any)) *statsLogger {
	l := &statsLogger{logf: logf, sources: map[string]func() map[string]uint64{}, last: map[string]uint64{}}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer = c.AfterFunc(statsEvery, l.tick)
	return l
}

// add reads counters under prefix from the next tick on.
func (l *statsLogger) add(prefix string, counters func() map[string]uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sources[prefix] = counters
}

func (l *statsLogger) tick() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped { // a tick that fired as stop ran
		return
	}
	now := map[string]uint64{}
	for prefix, counters := range l.sources {
		for name, v := range counters() {
			now[prefix+name] = v
		}
	}
	if failureChanged(l.last, now) {
		l.logf("%s", statsLine(l.last, now))
	}
	l.last = now
	l.timer.Reset(statsEvery)
}

// stop ends the ticks: once it returns, nothing more is logged.
func (l *statsLogger) stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stopped = true
	l.timer.Stop()
}
