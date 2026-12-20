# nebridge memory budget (plan 4 Phase 5)

The iOS Packet Tunnel extension is killed at about 50 MiB `phys_footprint`
(Apple, forums 73148). The design budget is <= 30 MiB steady and <= 40 MiB
peak on the device. About 15 MiB of the footprint is not Go memory
(Tailscale, `tstest/membudget/membudget_test.go:44-45`), so the Go runtime
gets at most 24 MiB of mapped memory. The Mac and simulator tests measure
two things. The first is the Go live heap after GC. The second is
`/memory/classes/total:bytes - /memory/classes/heap/released:bytes`, the
quantity `debug.SetMemoryLimit` governs, which counts idle unreturned
heap, stacks and GC metadata. Device `phys_footprint` is measured by hand
(M-7.1, Phase 8) and compared with these figures here.

## Tuning (tune_ios.go, GOOS=ios only)

| Setting | Value | Why |
|---|---|---|
| `device.QueueStagedSize`, `QueueOutboundSize`, `QueueInboundSize`, `QueueHandshakeSize` | 64 | Tailscale's iOS values (`wgengine/wgcfg/mem_ios.go:18-21`); upstream iOS has 128/1024/1024/1024 |
| `StagedBudget` G (wgdevice, `stagebudget`) | 64 | Tailscale's global staged limit (`mem_ios.go:22`), emulated from outside the device at the TUN seam |
| `device.PreallocatedBuffersPerPool` C | 1024 | upstream's iOS value: a cap on outstanding buffers per pool (each a lazily filled `sync.Pool`), not an allocation |
| Headroom H | 512 | buffers in motion: at b = 1 the device-wide queues hold at most 64 + 64 + 64 = 192, plus one per handshake worker |
| connmgr | BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536 | r = 3 receive functions of b = 1, so F = r*b + max(b, 1) = 4 |
| `debug.SetMemoryLimit` | 24 MiB | a GC-pressure target, not a cap; kept at the budget after measuring (peak 17.7-19.1 MiB): a limit at the peak would keep the GC busy near the steady 13-15 MiB (plan row 42) |
| `FreeOSMemory` | after an Apply that changed the peer set, at most once per 10 s | as Tailscale does before a netmap rebuild |

Pool inequality: C >= G + N + F + H, so at C = 1024 the netmap may hold
N <= 444 peers (N <= 416 if F were 32). Above that, `Status` warns and
`bridge.pool_headroom` goes below 0. `Start` refuses a device when
C < G + F + H.

## Packet filter flow table (plan 3 Phase 4, DW-4.9)

`packetfilter.Options.MaxFlows` is 1024 on iOS (`iosMaxFlows`,
`tuning.go`) and 4096 on the desktop (`packetfilter.DefaultMaxFlows`).
The table is one fixed slab of 52-byte entries (two 16-byte addresses,
two ports, protocol, family, three `int32` links) plus `int32` hash
buckets (a power of two at least twice the size), allocated once in
`packetfilter.New` and never grown; inserting into a full table evicts
the least recently used flow and allocates nothing. Only UDP flows and
ICMP echo identifiers take entries (TCP is stateless, plan 3 Decision
20), so TCP browsing through an exit node uses none.

| MaxFlows | Bytes allocated (`TestP3_DW_4_9_TableBytes`) | Per entry |
|---|---|---|
| 1024 (iOS) | 65,633 | 64 B |
| 4096 (desktop) | 245,859 | 60 B |

At 1024 the table is 64 KiB, an eighth of the 512 KiB the plan allows
and about 1.3% of the ~5 MiB margin under the 24 MiB budget. `make
test-ios-heap` step (e) fills it (2048 distinct outbound UDP flows to
peer 0) inside the sampled window, so its peak counts the full table.

## Budgets

| Tier | Quantity | Budget | Source |
|---|---|---|---|
| host (`make test`, e2e `TestP4_DW_5_1_BridgeHeapHostTier`) | startup live heap | <= 8 MiB | Tailscale membudget |
| host | live heap per netmap peer | <= 64 KiB | Tailscale membudget |
| iOS (`make test-ios-heap`) | live heap after GC at the end | <= 12 MiB | plan |
| iOS | peak total - heap/released during (a)-(e) ((e) since plan 3 Phase 4) | <= 24 MiB | fixed 2026-11-24 (below) |
| iOS | goroutines | <= B + 2N + 16 | fixed 2026-11-24 (below) |
| iOS | marginal per peer (21 vs 201 netmap peers) | heap <= 64 KiB, goroutines <= 2 | plan |

The two provisional thresholds were fixed on 2026-11-24 from the runs
below, without raising either:

- **24 MiB of total - heap/released**: idle at 21 peers it is 10.8 MiB,
  13.4-14.6 MiB at 201 peers, and its peak over (a)-(d) is 17.7 and
  19.1 MiB in the first two runs below. That leaves about 5 MiB of margin for the device's own variation (M-7.1 and
  Phase 8 compare with `phys_footprint`), and 24 MiB plus about 15 MiB
  of non-Go footprint stays inside the 40 MiB peak budget.
- **Goroutine slack 16**: the bound B + 2N went over by at most 5 (6 in
  a scaled-down run). The extra goroutines come from control-plane work
  in flight: map stream reconnects, the settings apply and DERP. 16
  absorbs that with room for simulator scheduling noise. A per-peer
  leak still shows, because the marginal check holds it to 2.00 per
  peer, and the measured marginal is exactly 2.00.

The step (d) liveness checks and the negative control (DW-5.5) are in
the same run. With the budget, echo replies kept coming (at least 9 in
every second, 100% answered, longest gap 111 ms), the stream's delivered
rate was unchanged (500/s against 500/s), and the budget flushed
13,184 times. With `StagedBudget` 0 and the same constants, the flood
(offline UDP and ICMP echo, without the stream)
starved the pools within 5 s of starting: no echo reply for over 5 s.
That handle's `Stop` still returned.

## Measurements

Host tier, darwin, go1.27.4, 12 cores (2026-11-24, 20 runs under `-race`,
10 under `-cover`): startup 0.4-0.9 MiB, per peer 27-28 KiB.

The iOS runs below are appended by `scripts/ios/heap.sh` on a pass.

### Run 2026-11-24T09:41Z (commit 4966a03)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 0.98 MiB, total - heap/released 10.83 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.57 MiB, total - heap/released 14.60 MiB, goroutines 456; marginal per peer: heap 9256 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct 192.168.1.137:53812, peer 1 direct 192.168.1.137:57705, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14995 (blocked 0), peer 0 got 14995 (500/s), echoes 1499
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 12000, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 111ms) + stream (sent 30000, blocked 0, 500/s delivered vs 500/s in (a)); staged_flushes +13184
- During (a)-(d): peak total - heap/released 17.74 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 2.74 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.005s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-24T09:49Z (commit 20f871b)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 0.98 MiB, total - heap/released 10.47 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.56 MiB, total - heap/released 13.42 MiB, goroutines 456; marginal per peer: heap 9217 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:58343, peer 1 direct 192.168.1.137:51579, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 15000 (blocked 0), peer 0 got 15000 (500/s), echoes 1500
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 12000, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 108ms) + stream (sent 30000, blocked 0, 500/s delivered vs 500/s in (a)); staged_flushes +13181
- During (a)-(d): peak total - heap/released 19.12 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 2.81 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.004s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-24T09:54Z (commit a3cd65b)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 0.98 MiB, total - heap/released 10.53 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.57 MiB, total - heap/released 13.46 MiB, goroutines 456; marginal per peer: heap 9249 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:50436, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:62208, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14985 (blocked 0), peer 0 got 14985 (499/s), echoes 1498
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11998, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 111ms) + stream (sent 30000, blocked 0, 500/s delivered vs 499/s in (a)); staged_flushes +13188
- During (a)-(d): peak total - heap/released 17.13 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 2.78 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.003s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-24T20:21Z (commit 57dd6a8)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.07 MiB, total - heap/released 11.36 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.66 MiB, total - heap/released 16.38 MiB, goroutines 456; marginal per peer: heap 9229 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:50606, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:50100, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14860 (blocked 0), peer 0 got 14860 (495/s), echoes 1486
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11994, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 115ms) + stream (sent 29990, blocked 0, 500/s delivered vs 495/s in (a)); staged_flushes +13170
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 19.10 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 2.86 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.001s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T04:41Z (commit 03dcac1)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.09 MiB, total - heap/released 10.43 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.78 MiB, total - heap/released 16.28 MiB, goroutines 456; marginal per peer: heap 9810 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct 192.168.1.137:50327, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:53173, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14920 (blocked 0), peer 0 got 14920 (497/s), echoes 1492
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11996, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 113ms) + stream (sent 30000, blocked 0, 500/s delivered vs 497/s in (a)); staged_flushes +13178
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 18.88 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 4 (slack 16); live heap at the end 2.99 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.005s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T05:28Z (commit d6552ad)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.10 MiB, total - heap/released 10.63 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.77 MiB, total - heap/released 15.86 MiB, goroutines 456; marginal per peer: heap 9744 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct 192.168.1.137:57973, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:56058, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14980 (blocked 0), peer 0 got 14980 (499/s), echoes 1498
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11994, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 113ms) + stream (sent 29990, blocked 0, 500/s delivered vs 499/s in (a)); staged_flushes +13175
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 18.45 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 4 (slack 16); live heap at the end 2.96 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.002s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T06:01Z (commit 3cae111)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.09 MiB, total - heap/released 10.44 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.77 MiB, total - heap/released 13.86 MiB, goroutines 456; marginal per peer: heap 9766 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:55287, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:53763, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14965 (blocked 0), peer 0 got 14965 (499/s), echoes 1496
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11994, blocked 0) + echo 10/s to peer 1 (sent 600, answered 599 = 99.8%, fewest per 1 s window 9, longest gap 115ms) + stream (sent 30000, blocked 0, 500/s delivered vs 499/s in (a)); staged_flushes +13174
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 18.53 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 2.99 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.005s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T12:35Z (commit 10d6fe4)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.11 MiB, total - heap/released 11.89 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.83 MiB, total - heap/released 16.19 MiB, goroutines 456; marginal per peer: heap 10005 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:51517, peer 1 direct 192.168.1.137:58386, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14950 (blocked 0), peer 0 got 14950 (498/s), echoes 1495
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 11996, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 112ms) + stream (sent 29995, blocked 0, 500/s delivered vs 498/s in (a)); staged_flushes +13177
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 19.32 MiB (budget 24.00 MiB), peak goroutines 462, most over B + 2N 6 (slack 16); live heap at the end 3.34 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.003s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T13:19Z (commit c65c510)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.10 MiB, total - heap/released 11.67 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.83 MiB, total - heap/released 14.60 MiB, goroutines 456; marginal per peer: heap 10049 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct 192.168.1.137:57864, peer 1 direct 192.168.1.137:57592, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14930 (blocked 0), peer 0 got 14927 (498/s), echoes 1493
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 20000 (failed 0)
- (d) 200/s to 50 offline peers (sent 12000, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 10, longest gap 110ms) + stream (sent 29995, blocked 0, 500/s delivered vs 498/s in (a)); staged_flushes +13183
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 18.86 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 5 (slack 16); live heap at the end 3.37 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.004s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)

### Run 2026-11-25T15:06Z (commit 27cb6b6)

- Simulator runtime 26.2, go1.27.4, NumCPU 12, GOMAXPROCS 12
- Tuning: C 1024, G 64, F 4 (connmgr BatchSize 1, ReadersPerFamily 1, DERPQueueLen 32, DERPSlotSize 1536), H 512; queues 64; memory limit 24 MiB
- At 21 netmap peers: live heap 1.10 MiB, total - heap/released 10.65 MiB (idle), goroutines 96, so B = 54
- At 201 netmap peers: live heap 2.83 MiB, total - heap/released 17.46 MiB, goroutines 456; marginal per peer: heap 10042 B (budget 65536), goroutines 2.00 (budget 2)
- Paths: peer 0 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:52878, peer 1 direct [fd58:6922:217b:123d:c69:3c52:487:7051]:59565, the DERP-only peer derp
- (a) stream 500/s for 30s: sent 14975 (blocked 0), peer 0 got 14970 (499/s), echoes 1497
- (b) churn: 30 netmap changes, 1 s apart
- (c) DERP flood 2000/s from the DERP-only peer with the TUN reader stalled: sent 19980 (failed 0)
- (d) 200/s to 50 offline peers (sent 11998, blocked 0) + echo 10/s to peer 1 (sent 600, answered 600 = 100.0%, fewest per 1 s window 9, longest gap 108ms) + stream (sent 29995, blocked 0, 500/s delivered vs 499/s in (a)); staged_flushes +13184
- (e) flow table: 2048 outbound UDP flows (sent 2048, blocked 0): 1024 of 1024 held, 1077 evicted, 0 dropped inbound
- During (a)-(e): peak total - heap/released 19.03 MiB (budget 24.00 MiB), peak goroutines 461, most over B + 2N 4 (slack 16); live heap at the end 3.36 MiB (budget 12.00 MiB)
- Negative control (StagedBudget 0, same tuning): no echo reply for 5.001s after 10s of (d)'s flood (staged_flushes 0); Stop returned (<nil>)
