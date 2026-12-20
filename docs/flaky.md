# Flaky and hanging test ledger

One row per test that failed and then passed with no change, missed a time
bound once, or hung. Whoever sees it (builder, reviewer, fix round) adds the
row the same day, with the command, the machine (macOS host or lab) and the
load (`uptime`). A test listed twice is diagnosed and fixed, not rerun.

Rules:
- A hang fails in minutes, not ten: `make test`/`make cover` pass
  `-timeout $(TEST_TIMEOUT)` (3m) and `lab/lib/cover.sh` passes
  `-test.timeout=$LAB_TEST_TIMEOUT` (3m). The slowest package takes about
  12 s on macOS. Run Go by hand with `-timeout 3m` too.
- A test that fails after its whole wait is a product race until shown
  otherwise: keep the log and the goroutine dump; don't rerun it away.
- Status: `open` (not understood or not fixed), `fixed` (cause removed,
  commit named), `mitigated` (bounds widened, cause stays), `unverified`
  (a fix is in, no run has confirmed it).

| test | file | first seen | where | cause | status |
|---|---|---|---|---|---|
| TestSendErrnos | internal/node/adapters/connmgr/batchconn/conn_linux_test.go:194 (blocks in `c.rc.Write`, conn_linux.go:354) | 2026-11-22, plan 2 phase 3 build | Linux lab only (`lab/run.sh cover`): passed in phase 2's runs (19:24, 19:37 UTC, and the gate), then hung in all 6 phase 3 runs: both full `lab/run.sh cover` runs, each until the 10 m timeout, and 4 runs alone from a `git archive` of e5374dc with `-test.timeout 15s`, which each hit that 15 s timeout (2 with and 2 without `-coverpkg`; plan 2 fix ledger row 35) | The test's fake `sendmmsg` returns `EAGAIN` once on a socket that is really writable. `RawConn.Write` (internal/poll fd_unix.go `RawWrite`) first calls `prepareWrite`, which clears any write readiness already seen (runtime/netpoll.go `poll_runtime_pollReset`: `pd.wg.Store(pdNil)`), and Go's epoll registration is edge-triggered (`EPOLLET`, netpoll_epoll.go:66). An idle UDP socket never gets another `EPOLLOUT` edge, so `waitWrite` parks forever. It passes only when the socket's first edge is harvested by netpoll after `prepareWrite`, which is timing (inference, not reproduced). Fix belongs to the test: exercise the `EAGAIN` branch of `ioState.send` without parking on a writable socket (call it directly, or make the fake's `EAGAIN` real by filling the send buffer) | open (workflow C's fix round) |
| TestDW_7_1_ThreeNodesMesh | internal/e2e | 2026-11-22, plan 2 phase 2 build | macOS, full parallel `go test ./...` | 5.49 s against a 5 s bound, once. Likely the two-push race (plan 2 Decided During Build row 13: a ping before the newest node's endpoints arrive). The test now waits for every peer's endpoint first and logs connmgr `Stats` on a miss (row 25) | unverified |
| TestDW_1_1_JoinAndCLIDelete | internal/e2e/stream_test.go:58-71 | 2026-11-22, plan 2 phase 2 gate (minor finding) | macOS, `-race` | the 5 s join-to-ping bound missed once; same likely cause as TestDW_7_1 (`lists()` is satisfied before the new node's endpoints arrive) | open |
| TestP8_PTYShellEnvAndWindow | internal/node/adapters/sshserver | 2026-12-04, plan 8 final fix round | macOS, `make test` | "sizes []": a window-change request races the fake shell's exit, so the size is never recorded. 3 failures in 3000 runs on e652c2b, 0 in 3000 after the fix round's runner change (5352d63); cause not proven removed | unverified |
| scale (10k-stream binary) | lab/scenarios/scale.sh | 2026-12-04, plan 8 phase 6 `make lab` | lab, Podman VM at 2 GB | killed with exit 137 (SIGKILL) after its measurement had passed (31470 B per stream, limit 64 KiB); `lab/run.sh scale` alone passed right after. Likely memory pressure in the 2 GB VM, not confirmed | open |
