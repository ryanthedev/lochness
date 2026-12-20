# lochness-server benchmarks

Measured 2026-11-22 (plan 2 Phase 1, DW-1.8). Go 1.27.4. Cleartext HTTP
upgrade + Noise IK on loopback. The idle benchmark was rerun with TLS on
2026-11-24 (plan 3 Phase 2, DW-2.4; "Idle map streams over TLS" below).

## Idle map streams

`TestScaleIdleStreams` (`internal/e2e/scale_test.go`, skipped unless
`LOCHNESS_SCALE_N` is set). The test process is the server: the real core
with its hub, SQLite, `httpapi` and the generation poller. It re-runs its
own binary as the load generator, which opens one Noise map stream per node
through the node's `control` adapter. The server's numbers are therefore
not mixed with the clients'.

The nodes are inserted straight into the store. Every netmap is trimmed to
8 peers and stream opens notify nobody, so the run measures what an idle
stream costs rather than O(N²) netmap traffic during the ramp. The streams
are measured 3 s after the last one opened. The load generator reports the
distinct local IPs its streams used, and `lab/scenarios/scale.sh` fails
unless that is 4.

Limits of these numbers:

- "Opened in" is not the open cost of a real tailnet. The trimmed store reads
  the node list once and caches it, so it leaves out each open's full node
  read and its full netmap.
- The 10k row says nothing about a 10k-node tailnet with full netmaps. That
  would need delta netmaps (out of scope).

Each figure is (after - before) / N. Heap+stack is `HeapInuse + StackInuse`
after two `runtime.GC()` calls. RSS comes from `ps` on macOS and
`/proc/self/status` on Linux.

| N | OS | Source IPs | Opened in | RSS / stream | Heap+stack / stream | Goroutines / stream |
|---|---|---|---|---|---|---|
| 1,000 | macOS 26.2, M2 Max | 1 (127.0.0.1) | 269 ms | 55.1 KB | 37.5 KB | 1.00 |
| 4,000 | macOS 26.2, M2 Max | 1 | 1.09 s | 49.7 KB | 32.5 KB | 1.00 |
| 1,000 | Linux lab (podman machine, arm64, 8 CPUs) | 4 (127.0.0.2-5) | 245 ms | 41.2 KB | 37.1 KB | 1.00 |
| 10,000 | Linux lab | 4 | 3.08 s | 36.6 KB | 30.7 KB | 1.00 |

Budget (DW-1.8): heap+stack per idle stream at 1k of at most 64 KiB. It holds
on both systems (37.5 KB and 37.1 KB). The research baseline for a net/http
long-poll was 25.8 KB RSS and 24.3 KB heap+stack (`research/bench/idle`,
macOS). Per stream there is one goroutine: the hijacked connection's
handler, blocked in a 1-byte `noise.Conn.Read` that holds no message buffer
(plan 1 DW-5.5). The hub writes from a goroutine that exists only while it
has something to send.

### Idle map streams over TLS

Plan 3 Phase 2 (DW-2.4), 2026-11-24: the same test with
`LOCHNESS_SCALE_TLS=1`. The server's listener is `tls.NewListener` with a
test CA's ECDSA P-256 certificate (TLS 1.3, HTTP/1.1 only); each load
generator connector trusts that CA (`SetTLSRoots`). Plain-HTTP figures from
the same runs are beside them, for comparison with the table above.

| N | OS | TLS | Opened in | RSS / stream | Heap+stack / stream | Goroutines / stream |
|---|---|---|---|---|---|---|
| 1,000 | macOS 26.2, M2 Max | no | 247 ms | 54.4 KB | 39.2 KB | 1.00 |
| 1,000 | macOS 26.2, M2 Max | yes | 288 ms | 72.5 KB | 49.3 KB | 1.00 |
| 1,000 | Linux lab (podman, arm64, 8 CPUs) | no | 239 ms | 45.0 KB | 38.3 KB | 1.00 |
| 1,000 | Linux lab | yes | 350 ms | 60.9 KB | 48.8 KB | 1.00 |
| 10,000 | Linux lab | no | 2.97 s | 44.0 KB | 31.2 KB | 1.00 |
| 10,000 | Linux lab | yes | 3.59 s | 55.7 KB | 39.6 KB | 1.00 |

TLS adds about 10 KB of heap+stack per idle stream (the `tls.Conn` and its
record buffers, held by the handler goroutine through the hijack) and
11-18 KB of RSS; the 64 KiB budget still holds at 1k (49.3 KB macOS, 48.8 KB
Linux). Still one goroutine per stream. Reproduce with
`LOCHNESS_SCALE_TLS=1 LOCHNESS_SCALE_N=1000 go test -count=1 -run '^TestScaleIdleStreams$' -v ./internal/e2e`
(macOS) and `lab/run.sh scale` (both modes; `SCALE_TLS=1` for TLS only).

Not yet trimmed, and good enough for the budget: net/http's per-connection
`bufio` reader and writer and the handler's grown stack stay referenced
from the handler goroutine after the hijack. Research 5(b) lists the cuts
if a later target needs them.

Reproduce:

```
LOCHNESS_SCALE_N=1000 go test -count=1 -run '^TestScaleIdleStreams$' -v ./internal/e2e   # macOS
lab/run.sh scale    # Linux: 1,000 and 10,000 streams from 4 source IPs
```

## Storm: 1,000 changes in 1 s against 1,000 streams

`TestScaleStorm`: 1,000 streams with full netmaps (1,000 nodes, about
235 KB per netmap on the wire). After the ramp, the server calls
`NotifyNodeChanged` 1,000 times, spread over 1 s. The test counts the
netmaps the hub built and wrote, and the load generator counts the
envelopes and bytes each client received. The test ends when no netmap
has been written for 2 s. macOS, M2 Max.

| BatchTick | Changes issued in | Drained after | Netmap builds | Builds / client | Pushes / client | Bytes / client |
|---|---|---|---|---|---|---|
| 250 ms (default) | 1.0 s | 4.2 s | 4,000 | 4.0 | 4.0 | 0.94 MB |
| 0 (`HubConfig.BatchTick` < 0: push every change at once) | 177 s | 180 s | 580,189 | 580.2 | 341.9 | 78.7 MB |

The tick bounds the work at about one netmap per client per tick, however
many changes arrive. Without it, every change rebuilds every client's
netmap. The changes then queue behind the builds: issuing 1,000 of them
took about 3 minutes instead of 1 s. Superseding still drops the netmaps a
writer could not send in time (342 pushes for 580 builds per client).

Reproduce:

```
LOCHNESS_SCALE_N=1000 go test -count=1 -run '^TestScaleStorm$' -v ./internal/e2e
LOCHNESS_SCALE_N=1000 LOCHNESS_SCALE_TICK=0 go test -count=1 -run '^TestScaleStorm$' -v -timeout 20m ./internal/e2e
```

## ACL policy work per hub flush

`BenchmarkFlush` (`internal/server/core/policy/scale_test.go`), measured
2026-11-24 (plan 3 Phase 3 fix round) on an Apple M2 Max, Go 1.27.4,
`-cpu 1`: one `policy.Resolve` of 1000 nodes against 1000 rules (tag to
tag on port 22, plus one `*` source), then every node's part (`For`) and
`Sees` for every other node, which is what one hub flush of 1000 streams
does on top of building the netmaps.

| Nodes | Rules | Time per flush | Allocated | Allocs |
|---|---|---|---|---|
| 1000 | 1000 | 12 ms | 1.5 MB | 9033 |

The idle-stream rows above were measured without a policy and before this
phase; each Map now also indexes the node list for the policy (O(N), as
the netmap build already is). They were not rerun.
