package derprelay

import (
	"encoding/json"
	"expvar"
	"strconv"
)

// Counters returns Stats, intra-tailnet DERP relay counters (from the
// underlying derpserver), and LinkStats by field name ("Link" before the
// latter's), for a reader that cannot import this package (the server
// CLI's stats line).
func (r *Relay) Counters() map[string]uint64 {
	n, l := r.Stats(), r.LinkStats()
	out := map[string]uint64{"Full": n.Full, "Closed": n.Closed, "BadUpgrade": n.BadUpgrade,
		"LinkOut": l.Out, "LinkOutBytes": l.OutBytes, "LinkOutQueueFull": l.OutQueueFull, "LinkOutWriteFailed": l.OutWriteFailed,
		"LinkOutSrcNotExported": l.OutSrcNotExported, "LinkOutPairDenied": l.OutPairDenied, "LinkOutNoLink": l.OutNoLink, "LinkOutDisco": l.OutDisco,
		"LinkIn": l.In, "LinkInBytes": l.InBytes, "LinkNoLink": l.NoLink, "LinkTransit": l.Transit, "LinkSrcNotImported": l.SrcNotImported,
		"LinkDstNotExported": l.DstNotExported, "LinkPairDenied": l.PairDenied, "LinkDisco": l.Disco, "LinkOverBudget": l.OverBudget,
		"LinkInjectDropped": l.InjectDropped, "LinkInjectReconnect": l.InjectReconnect}
	if r.srv != nil {
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(r.srv.ExpVar(false).String()), &raw) == nil {
			addExpvarUint(out, raw, "packets_sent", "PacketsSent")
			addExpvarUint(out, raw, "bytes_sent", "BytesSent")
		}
		if v := expvar.Get("derp_packets_dropped"); v != nil {
			if n, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
				out["PacketsDropped"] = n
			}
		}
	}
	return out
}

func addExpvarUint(dst map[string]uint64, raw map[string]json.RawMessage, srcKey, dstKey string) {
	if b, ok := raw[srcKey]; ok {
		if v, err := strconv.ParseUint(string(b), 10, 64); err == nil {
			dst[dstKey] = v
		}
	}
}
