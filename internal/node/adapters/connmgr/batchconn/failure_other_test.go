//go:build !linux

package batchconn

import (
	"fmt"
	"slices"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
)

// The portable socket's startup line carries the batchconn prefix too.
func TestStartupLinePrefixed(t *testing.T) {
	var logs logtest.Recorder
	c := listen(t, "udp4", Options{BatchSize: 1, Logf: logs.Logf})
	want := []string{fmt.Sprintf("batchconn: udp %s: single-datagram reads, batch 1", c.LocalAddr())}
	if !slices.Equal(logs.Lines(), want) {
		t.Fatalf("logs %q, want %q", logs.Lines(), want)
	}
}
