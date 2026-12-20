package wgdevice

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
)

// wireguard-go's log formats this adapter acts on (device/receive.go,
// send.go, timers.go at the pinned version). A peer's lines start with
// the peer as "%v - " or "%s - ".
const (
	fmtHandshakeResponse = "%v - Received handshake response"                             // receive.go:403: the recovery signal
	fmtGiveUp            = "%s - Handshake did not complete after %d attempts, giving up" // timers.go:81
	fmtInvalidInitiation = "Received invalid initiation message from %s"                  // receive.go:364
	fmtInvalidResponse   = "Received invalid response message from %s"                    // receive.go:396
)

// maxLimitPeers caps the peers with their own entries; further peers'
// failures share their format's peerless entry.
const maxLimitPeers = 1024

// limiter throttles wireguard-go's Errorf lines (and the few Verbosef
// lines worth an operator's eye) to counts 1, 2, 4, ... per entry, each
// line prefixed "wireguard: " (docs/errors-and-logging.md section 5).
//
// A line about a peer is counted per (peer, format), so one failing peer
// cannot mute another. The logger never sees a success, so a peer's
// entries recover on wireguard-go's "Received handshake response" for that
// peer: a response proves our initiation was delivered, so the send path
// works, and a healed path re-handshakes within the rekey interval.
// "Received handshake initiation" is no signal: it is logged just before
// the response send, which can be the very send that fails. Peerless
// formats are cumulative and never recover: some are attacker-reachable
// (a bad initiation), the rest have no success signal (TUN errors).
//
// Bounded: a peer has entries only while it fails (recovery deletes
// them), at most maxLimitPeers peers have entries, and peerless entries
// are keyed by wireguard-go's fixed format strings.
type limiter struct {
	logf lf.Func

	mu       sync.Mutex
	peers    map[string]map[string]*lf.Failures // peer -> format -> run
	peerless map[string]*lf.Failures            // format -> run
}

func newLimiter(logf lf.Func) *limiter {
	return &limiter{logf: logf, peers: map[string]map[string]*lf.Failures{}, peerless: map[string]*lf.Failures{}}
}

// errorf is wireguard-go's Errorf.
func (l *limiter) errorf(format string, args ...any) {
	peer, ok := peerOf(format, args)
	l.mu.Lock()
	f := l.entry(peer, ok, format)
	n, log := f.Fail()
	l.mu.Unlock()
	if log {
		l.logf("wireguard: %s (failure %d)", fmt.Sprintf(format, args...), n)
	}
}

// verbosef is wireguard-go's Verbosef: a peer's handshake response
// recovers its entries; the give-up and invalid-message lines are
// throttled as errors; the rest (per-packet chatter) is discarded.
func (l *limiter) verbosef(format string, args ...any) {
	switch format {
	case fmtHandshakeResponse:
		if len(args) > 0 {
			l.recover(fmt.Sprint(args[0]))
		}
	case fmtGiveUp, fmtInvalidInitiation, fmtInvalidResponse:
		l.errorf(format, args...)
	}
}

// entry is the run for format, per peer when hasPeer and the cap allows.
// l.mu is held.
func (l *limiter) entry(peer string, hasPeer bool, format string) *lf.Failures {
	if hasPeer {
		byFormat, ok := l.peers[peer]
		if !ok && len(l.peers) < maxLimitPeers {
			byFormat = map[string]*lf.Failures{}
			l.peers[peer] = byFormat
		}
		if byFormat != nil {
			return getOrNew(byFormat, format)
		}
	}
	return getOrNew(l.peerless, format)
}

func getOrNew(m map[string]*lf.Failures, format string) *lf.Failures {
	f, ok := m[format]
	if !ok {
		f = new(lf.Failures)
		m[format] = f
	}
	return f
}

// recover ends every run of peer, logging each that had failures, and
// forgets the peer, so its next failure logs as count 1.
func (l *limiter) recover(peer string) {
	l.mu.Lock()
	byFormat := l.peers[peer]
	delete(l.peers, peer)
	l.mu.Unlock()
	for _, format := range slices.Sorted(maps.Keys(byFormat)) {
		if n := byFormat[format].Recover(); n > 0 {
			l.logf("wireguard: %s: recovered after %d failures (%s)", peer, n, operation(format))
		}
	}
}

// peerOf is the peer a wireguard-go line is about: its first argument,
// when the format starts with the peer.
func peerOf(format string, args []any) (string, bool) {
	if len(args) == 0 || !strings.HasPrefix(format, "%v - ") && !strings.HasPrefix(format, "%s - ") {
		return "", false
	}
	return fmt.Sprint(args[0]), true
}

// operation names a peer format for its recovery line: the text after
// the peer, without a trailing cause ("Failed to send data packets").
func operation(format string) string {
	op := format[len("%v - "):]
	if i := strings.Index(op, ": %v"); i >= 0 {
		op = op[:i]
	}
	return op
}
