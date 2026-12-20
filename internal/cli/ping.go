package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
)

const pingHelp = `Send disco pings to the peer NAME (its name, MagicDNS name or overlay address), one a
second, and print each pong as it comes: the path it took (direct(ADDR:PORT) or
derp(REGION)) and its round trip, then min/avg/max. A peer without a direct path is
pinged through DERP while each ping also probes its UDP candidates, so a later one may
go direct. With --until-direct (the default) the pings stop at the first direct pong,
and the command fails when none came direct.`

// pingInterval spaces the pings after a pong; sleep waits it out (a
// test seam).
const pingInterval = time.Second

var sleep = time.Sleep

// ping pings r.args[0] up to count times, each pong waited for at most
// timeout, printing a line per ping and then a summary. It fails when no
// pong came, or, with untilDirect, when none came over a direct path.
func (r *runner) ping(count int, timeout time.Duration, untilDirect bool) error {
	switch {
	case len(r.args) == 0:
		return cliflag.UsageError{Msg: "missing NAME"}
	case len(r.args) > 1:
		return cliflag.UsageError{Msg: fmt.Sprintf("unknown argument %q", r.args[1])}
	case count < 1:
		return cliflag.UsageError{Msg: fmt.Sprintf("--count %d: want at least 1", count)}
	case timeout < time.Millisecond || timeout > localapi.MaxPingTimeout:
		return cliflag.UsageError{Msg: fmt.Sprintf("--timeout %v: want 1ms to %v", timeout, localapi.MaxPingTimeout)}
	}
	req := localapi.PingRequest{Target: r.args[0], TimeoutMS: timeout.Milliseconds()}
	var rtts []float64
	var last localapi.PingResult
	direct, pause := false, false
	for range count {
		if pause {
			sleep(pingInterval)
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout+shortTimeout)
		res, err := r.client.Ping(ctx, req)
		cancel()
		switch {
		case err != nil:
			return err
		case res.PeerName == "": // the target named no peer: no use asking again
			return errors.New(res.Error)
		}
		last = res
		if res.Error != "" {
			cliflag.Say(r.stdout, "no pong from %s (%s): %s\n", res.PeerName, ipText(res), res.Error)
			pause = false // the timeout already spaced it
			continue
		}
		cliflag.Say(r.stdout, "pong from %s (%s) via %s in %s\n", res.PeerName, ipText(res),
			pathText(localapi.PeerPath{Kind: res.Kind, Addr: res.Addr, Region: res.Region}), msText(res.LatencyMS))
		rtts, pause = append(rtts, res.LatencyMS), true
		if res.Kind == localapi.PathDirect {
			direct = true
			if untilDirect {
				break
			}
		}
	}
	if len(rtts) == 0 {
		return fmt.Errorf("no pong from %s (%s)", last.PeerName, ipText(last))
	}
	lo, hi, sum := rtts[0], rtts[0], 0.0
	for _, x := range rtts {
		lo, hi, sum = min(lo, x), max(hi, x), sum+x
	}
	cliflag.Say(r.stdout, "%d pongs from %s, round trip min/avg/max %s/%s/%s\n", len(rtts), last.PeerName, msText(lo), msText(sum/float64(len(rtts))), msText(hi))
	if untilDirect && !direct {
		return fmt.Errorf("no direct path to %s yet: every pong came through DERP", last.PeerName)
	}
	return nil
}

// ipText is the peer's overlay address, or "-" when it has none.
func ipText(res localapi.PingResult) string {
	if !res.PeerIP.IsValid() {
		return "-"
	}
	return res.PeerIP.String()
}
