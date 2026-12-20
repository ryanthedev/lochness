# connmgr benchmarks

Measured 2026-11-22. The sections below say which phase each table comes from (Phase 2: direct UDP only; Phase 4: DERP; Phase 5: disco and STUN demux).

- **Linux:** the podman lab (`lab/run.sh bench-udp`). podman-machine-default (applehv, arm64, 8 vCPUs), kernel 6.17.7-300.fc43.aarch64, veth pairs on a bridge in network namespaces.
- **macOS:** the host, an Apple M2 Max on macOS 26.2.

The lab's micro-benchmarks (allocs, pps, syscalls) run the test binaries that `lab/run.sh` builds with `-cover -covermode=set`. Every basic block also sets a coverage counter, so lab pps is a little low. `lochnessd` (the tunnel rows) is a normal build.

Two full `lab/run.sh bench-udp` runs on the same tree gave the numbers below. Run 2 is on the final sources; run 1 came before a send-chunking fix that is not on this path. The VM's numbers vary a lot between runs: run 1 came out 1.5 to 4 times slower, for a reason not established (the podman machine is shared). Read the tables as orders of magnitude, not as small differences.

## Direct receive path: allocations (DW-2.2)

`BenchmarkReceive` (connmgr) calls connmgr's `conn.ReceiveFunc` once per op: socket read, WireGuard shape check, then the source-to-peer lookup. It runs over a loopback UDP pair with 1200-byte transport-shaped datagrams. The sender is a batchconn socket (GSO on Linux) and allocates nothing per batch, so process-wide `allocs/op` measures the receiver.

| Platform | Read | ns/op (run 2 / run 1) | pkts/op | allocs/op |
|---|---|---|---|---|
| Linux, GRO on | recvmmsg, 128 slots, 2 GRO reads split | 7,729 / 19,707 | 66.7 | **0** |
| Linux, `LOCHNESS_DISABLE_GRO=1` | recvmmsg, 128 slots | 26,126 / 62,418 | 88.0 | **0** |
| macOS | `ReadFromUDPAddrPort`, 1 per call | 6,432 | 1.0 | **0** |

`batchconn`'s own `BenchmarkReceive` (one `ReadBatch` per op) is also 0 allocs/op on both systems. `TestGROSplitAndGSO` (Linux) checks that loopback GRO reads really are coalesced and get split, so the GRO-on row exercises the copy into wireguard-go's buffers. The copy allocates nothing, which answers the phase's open question.

Commands: `go test -bench=Receive -benchmem ./internal/node/adapters/connmgr/...` (macOS); in the lab, the scenario runs the connmgr test binary with `-test.bench '^BenchmarkReceive$' -test.benchmem`, with and without `LOCHNESS_DISABLE_GRO=1`, and fails if `0 allocs/op` is missing.

## Packets per second by batch size (DW-2.3)

`batchconn` `BenchmarkPPS`: one `ReadBatch` per op over loopback, with a flooding sender in the same process (Linux run 2; run 1 in parentheses).

| Batch | Linux pps, GRO on | Linux pps, GRO off | Linux recvmmsg calls / packet | macOS pps (single read) |
|---|---|---|---|---|
| 1 | 484,538 (297,688) | 437,549 (263,835) | 1.030 | 144,201 |
| 8 | 1,192,148 (812,516) | 1,538,230 (716,705) | 0.128 | 148,592 |
| 32 | 3,161,159 (1,219,718) | 2,637,498 (1,624,720) | 0.032 | 87,832 |
| 128 | 8,325,485 (3,407,277) | 1,956,215 (972,311) | 0.016 | 143,557 |

- GRO is enabled only for a batch of at least 64 (`batchconn.MaxSegments`), so one coalesced read always fits once split. The batch 1, 8 and 32 rows read without GRO in both columns, so their differences are run-to-run noise. At batch 128, GRO gives about 4 times the pps.
- Syscalls per packet come from `strace -f -c -e trace=recvmmsg` over a 20,000-op run (GRO on). The count includes calls that returned EAGAIN before the runtime parked the reader. At batch 128 each recvmmsg returns about 65 datagrams from at most 2 coalesced kernel messages.
- On macOS every call reads one datagram whatever the batch, so its column is the single-read baseline (`go test -bench=PPS ./internal/node/adapters/connmgr/batchconn/` on the host; the batch=32 dip is noise). `recvmsg_x` could replace it behind the same `batchconn.Conn`.

## Over the tunnel: iperf3 and latency (DW-2.3)

Two LAN nodes run `lochnessd --static-peers` on real TUNs (`lochness0`, MTU 1280), with connmgr as the Bind. iperf3 TCP runs lan1 to lan2 over the overlay for 10 s, and a ping (every 50 ms) runs alongside it. The p99 is that ping's round-trip time under load.

| Offload (both nodes) | lochnessd socket log | Gbit/s, run 2 (run 1) | ping p99 under load, run 2 (run 1) |
|---|---|---|---|
| GSO + GRO on (default) | `GSO true, GRO true` | 2.25 (1.01) | 1.2 ms (32.9 ms) |
| `LOCHNESS_DISABLE_GRO=1` | `GSO true, GRO false` | 1.85 (0.91) | 2.8 ms (25.6 ms) |
| `LOCHNESS_DISABLE_GSO=1` | `GSO false, GRO true` | 2.19 (0.51) | 1.1 ms (86.0 ms) |
| both off | `GSO false, GRO false` | 2.19 (0.50) | 1.4 ms (62.6 ms) |

- Each kill switch takes effect: the scenario fails unless every `lochnessd` socket log line (`udp <addr>: recvmmsg/sendmmsg, batch 128, GSO <on>, GRO <off>`) shows the expected state after a restart with the variable set.
- The two runs disagree on what offload is worth. Run 2 shows GRO helping (2.25 vs 1.85 Gbit/s) and GSO hardly mattering; run 1 showed GSO doubling throughput. One TCP flow in a shared VM is too noisy to rank the offloads; a dedicated Linux host would settle it.
- The ping p99 is measured under a saturating TCP flow, so it mostly shows queueing behind that flow; it is not an idle-path latency.

## GC rate (DW-2.3)

`GODEBUG=gctrace=1` on both daemons, a 60 s iperf3 run with GSO + GRO on:

| Run | Gbit/s | Sender GC cycles | Receiver GC cycles |
|---|---|---|---|
| 2 | 3.21 | 0 (0.00/s) | 0 (0.00/s) |
| 1 | 0.58 | 1 (0.02/s) | not counted |

## DERP receive (DW-4.4)

`go test -run '^$' -bench DERPReceive -benchmem -count 3 ./internal/node/adapters/connmgr/` on the host (macOS, Apple M2 Max, 2026-11-22). A derpfake relay on loopback TCP writes one prebuilt 1,200-byte `RecvPacket` frame per packet as fast as it can; each op is one call of connmgr's DERP receive function: `derp.Client.Recv` on the client's reader goroutine, a copy into the hand-off queue's slot, then a copy from the slot into wireguard-go's buffer with the sender's endpoint.

| Run | ns/op | pkts/op | B/op | allocs/op | drops/pkt |
|---|---|---|---|---|---|
| 1 | 3177 | 1.0 | 64 | 1 | 0.002 |
| 2 | 4041 | 1.0 | 64 | 1 | 0.007 |
| 3 | 3652 | 1.0 | 64 | 1 | 0.002 |

- **1 alloc/op (64 B), stated as the phase allows:** `derp.Client.Recv` returns each packet as a `ReceivedPacket` in a `ReceivedMessage` interface, which boxes it. Everything of ours on the path is preallocated (queue slots grow once to the packet size).
- The receive function returns about one packet per call because the consumer outruns a single producer; the few drops are packets the queue (128 slots) shed while the benchmark's timer was stopped.
- Over `net.Pipe` the same loop shows 3 allocs/op: the pipe's read deadline (`Recv` resets it on every call) allocates a timer. Real TCP does not, so the TCP numbers are the ones to compare.
- The direct receive path (`BenchmarkReceive`, same run) still reports 0 allocs/op with the DERP code in place.

Linux (the lab image under podman, arm64, 8 CPUs, the connmgr test binary run directly with `-test.benchtime 2s`, no `-cover`; batch 128):

| Benchmark | ns/op | pkts/op | B/op | allocs/op | per packet |
|---|---|---|---|---|---|
| `BenchmarkDERPReceive` | 40096 | 38.85 | 4101 | 64 | 1.65 allocs, 106 B; 0.65 drops |
| `BenchmarkReceive`, GRO on | 6535 | 64.86 | 0 | 0 | 0 |
| `BenchmarkReceive`, `LOCHNESS_DISABLE_GRO=1` | 19504 | 78.89 | 0 | 0 | 0 |

- With batch 128 each call drains what the reader goroutine queued, so the producer outruns the receive function and the 128-slot queue drops the oldest (0.65 drops per delivered packet in this flood). The allocations per packet are above macOS's 1, from `derp.Client.Recv`'s boxing plus the Linux TCP read path; DW-4.4 only asks that they be stated.
- DW-2.2 still holds on Linux: the direct receive path is 0 allocs/op with GRO on and off after this phase's demux changes (direct-path confirmation, handshake dedupe).

## Send with the relay copy (gate review)

Until disco (Phase 5) every packet to a peer goes over UDP and through the home DERP region, also when its direct path is confirmed (plan row 53). A confirmed peer's relay copy goes only into a free slot of the shared send queue and never evicts another packet (row 57). `BenchmarkSend`: one Send of one 1,200-byte packet per op to a confirmed peer over memnet UDP, without a DERP region (`udp`) and with a derpfake relay on loopback TCP that discards what it gets (`udp+derp`). `go test -run '^$' -bench '^BenchmarkSend$' -benchmem -count 3 ./internal/node/adapters/connmgr/` on the host (macOS, Apple M2 Max, 2026-11-22).

| Case | ns/op (3 runs) | B/op | allocs/op | relay copies lost per op |
|---|---|---|---|---|
| `udp` | 391, 348, 367 | 1280 | 1 | 0 |
| `udp+derp` | 628, 692, 693 | 1430-1450 | 1 | 0.87-0.89 |

- The relay copy adds about 75% to the sender's cost per packet. The bytes on the wire can double, and the relay carries every node's traffic.
- At this rate the DERP writer (one TCP frame per packet) falls behind, the send queue stays full, and about 87% of the copies are skipped (`Stats.DERPCopySkips`). For a peer whose UDP works, UDP carries the traffic; relay-only peers' packets are not displaced by the copies.
- The 1 alloc/op (1,280 B) in both rows is memnet's copy of each datagram, not connmgr's send path. The extra B/op with DERP come from the writer goroutine (allocations are process-wide).

Since Phase 5, a peer with a disco key gets each packet on one path only: over UDP once its direct path is pong-verified, otherwise through the relay. The relay copy above remains only for peers without a disco key (plan rows 60, 61).

## Direct receive path with the disco/STUN demux (DW-5.3)

`BenchmarkReceiveDisco` is `BenchmarkReceive` on an open Conn whose demux runs every Phase 5 stage. The peer has a disco key, its sender address is pong-verified (by a real ping and pong over UDP), and a STUN probe is left outstanding, so every datagram goes through the STUN check (`stun.Is`), the disco magic check, the WireGuard shape check and the accepted-source lookup. Measured 2026-11-22. `go test -run '^$' -bench '^BenchmarkReceive(Disco)?$' -benchmem -count 3 ./internal/node/adapters/connmgr/` on the host (macOS, Apple M2 Max). On Linux, the connmgr test binary was built without `-cover` (`GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c`) and run in the lab image under podman (arm64, 8 CPUs) with `-test.benchtime 2s -test.count 3`, batch 128.

| Platform | Benchmark | ns/op (3 runs) | pkts/op | allocs/op |
|---|---|---|---|---|
| macOS | `BenchmarkReceive` | 8081, 6986, 6105 | 1.0 | **0** |
| macOS | `BenchmarkReceiveDisco` | 5827, 6045, 6755 | 1.0 | **0** |
| Linux, GRO on | `BenchmarkReceive` | 11947, 25090, 25079 | 69.7-71.0 | **0** |
| Linux, GRO on | `BenchmarkReceiveDisco` | 24005, 22640, 16001 | 70.7-71.6 | **0** |
| Linux, `LOCHNESS_DISABLE_GRO=1` | `BenchmarkReceive` | 53844, 53888, 58996 | 87.1-94.3 | **0** |
| Linux, `LOCHNESS_DISABLE_GRO=1` | `BenchmarkReceiveDisco` | 50716, 47606, 40575 | 88.9-91.6 | **0** |

- The demux adds no allocation on either system. The disco and STUN stages cost a few byte compares and, only while a probe is outstanding, `stun.Is`.
- The Linux ns/op are 1.5 to 4 times the Phase 4 rows. Both benchmarks moved together in the same run, so the difference is the shared VM, not the demux (see the note on run-to-run variance at the top).

## Refused disco ping (plan 3 DW-8.1)

`pathsel.BenchmarkGotPingRateLimited` is `Selector.GotPing` for a fresh sealed ping from an unverified source whose host is over its reply limit, the cost of each datagram of a spoofed flood once the limit holds. The stamps are spread so the replay memory always has room, so what refuses each ping is the limit. Each ping comes from a fresh, never-answered port of that host (the unknown-source refusal path). Measured 2026-11-25, `go test -run '^$' -bench '^BenchmarkGotPingRateLimited$' -benchmem -count 3 ./internal/node/adapters/connmgr/pathsel/` on the host (macOS, Apple M2 Max): 860, 870, 744 ns/op, **0** B/op, **0** allocs/op (it allocated one `addrState` per new source port before the fix). `TestP3_DW_8_1_RefusedPingAllocatesNothing` holds the 0 in the test suite. `BenchmarkReceiveDisco` in the same session: 6166, 6944, 6044 ns/op, 0 B/op, 0 allocs/op.
