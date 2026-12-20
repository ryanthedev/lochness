#!/usr/bin/env bash
# bench-udp (plan 2 DW-2.2, DW-2.3): connmgr's UDP path on Linux.
#   allocs   connmgr's BenchmarkReceive (recvmmsg) reports 0 allocs/op,
#            GRO on and with LOCHNESS_DISABLE_GRO=1
#   pps      batchconn's BenchmarkPPS at batch sizes 1, 8, 32, 128 over
#            loopback, and recvmmsg calls per packet under strace -c
#   tunnel   two LAN nodes on real TUNs (static peers): iperf3 Gbit/s and
#            ping p99 under load, GSO/GRO on, GRO off, GSO off; each kill
#            switch shows in lochnessd's socket log line
#   gc       GC cycles per second of the sending and the receiving
#            lochnessd over a 60 s iperf3 run (GODEBUG=gctrace=1)
# The micro-benchmarks run the lab's test binaries, which lab/run.sh
# builds with -cover (counters on every block: pps is a little low).
# Results go to stdout as "lab: BENCH ..." lines for
# internal/node/adapters/connmgr/BENCH.md. BENCH_SECS (default 60) sets
# the GC run, BENCH_IPERF_SECS (default 10) the other iperf3 runs.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
lab_begin

CM=$LAB_TESTBIN/github.com-ryanthedev-lochness-internal-node-adapters-connmgr.test
BC=$LAB_TESTBIN/github.com-ryanthedev-lochness-internal-node-adapters-connmgr-batchconn.test
D=$LAB_BIN/lochnessd
for b in "$CM" "$BC" "$D"; do [ -x "$b" ] || lab_fail "missing $b"; done
GC_SECS=${BENCH_SECS:-60}
IPERF_SECS=${BENCH_IPERF_SECS:-10}
export GOCOVERDIR=$LAB_STATE
ip link set lo up
lab_log "BENCH host: $(nproc) CPUs, kernel $(uname -r)"

# --- allocs: 0 allocs/op on the direct receive path, GRO on and off.
for gro in on off; do
	env=()
	[ "$gro" = off ] && env=(LOCHNESS_DISABLE_GRO=1)
	out=$(env "${env[@]}" "$CM" -test.run '^$' -test.bench '^BenchmarkReceive$' -test.benchmem -test.benchtime 2s 2>&1) ||
		{ echo "$out" >&2; lab_fail "connmgr BenchmarkReceive (GRO $gro) failed"; }
	line=$(grep '^BenchmarkReceive' <<<"$out") || lab_fail "no benchmark line: $out"
	grep -q ' 0 allocs/op' <<<"$line" || lab_fail "GRO $gro: receive path allocates: $line"
	lab_log "BENCH receive GRO $gro: $line"
done

# --- pps by batch size, and recvmmsg calls per packet.
for gro in on off; do
	env=()
	[ "$gro" = off ] && env=(LOCHNESS_DISABLE_GRO=1)
	out=$(env "${env[@]}" "$BC" -test.run '^$' -test.bench '^BenchmarkPPS$' -test.benchtime 2s 2>&1) ||
		{ echo "$out" >&2; lab_fail "batchconn BenchmarkPPS failed"; }
	while read -r l; do lab_log "BENCH pps GRO $gro: $l"; done < <(grep '^BenchmarkPPS' <<<"$out")
done
for batch in 1 8 32 128; do
	iters=20000
	out=$(strace -f -c -e trace=recvmmsg -o "$LAB_STATE/strace-$batch" \
		"$BC" -test.run '^$' -test.bench "^BenchmarkPPS\$/^batch=$batch\$" -test.benchtime "${iters}x" 2>&1) ||
		{ echo "$out" >&2; lab_fail "strace of BenchmarkPPS batch=$batch failed"; }
	pkts=$(grep -o '[0-9.]* pkts/op' <<<"$out" | awk -v n="$iters" '{ printf "%d", $1 * n }')
	calls=$(awk '$NF == "recvmmsg" { print $4 }' "$LAB_STATE/strace-$batch")
	[ -n "$calls" ] && [ "${pkts:-0}" -gt 0 ] || lab_fail "batch=$batch: no recvmmsg count or packets ($calls, $pkts)"
	lab_log "BENCH syscalls batch=$batch: $calls recvmmsg calls for $pkts packets: $(awk -v c="$calls" -v p="$pkts" 'BEGIN { printf "%.3f", c / p }') per packet (GRO on)"
done

# --- the tunnel: two LAN nodes with static peers on real TUNs.
PORT=41641
TUN=lochness0
topo_lan 2
overlay() { echo "100.64.0.$1"; }
declare -a KEY
for n in 1 2; do
	KEY[n]=$(ns_exec "lan$n" "$D" --state "$LAB_STATE/lan$n-state" --print-node-key)
done
for n in 1 2; do
	m=$((3 - n))
	printf '{"addresses":["%s/32"],"listen_port":%d,"peers":[{"node_key":"%s","allowed_ips":["%s/32"],"endpoints":["%s:%d"]}]}\n' \
		"$(overlay "$n")" "$PORT" "${KEY[m]}" "$(overlay "$m")" "$(node_ip "lan$m")" "$PORT" >"$LAB_STATE/lan$n.json"
done

# start_nodes <env>...: (re)start both daemons with the environment.
start_nodes() {
	local n
	for n in 1 2; do
		if [ -f "$LAB_STATE/lan$n.pid" ]; then
			kill "$(cat "$LAB_STATE/lan$n.pid")" 2>/dev/null || true
		fi
	done
	sleep 0.5
	for n in 1 2; do
		ns_bg "lan$n" "lochnessd-lan$n.log" env "$@" "$D" --tun="$TUN" --state "$LAB_STATE/lan$n-state" \
			--static-peers="$LAB_STATE/lan$n.json" >"$LAB_STATE/lan$n.pid"
	done
	for n in 1 2; do
		wait_for_log "lochnessd-lan$n.log" "lochnessd: up: ${KEY[n]}" 10
	done
	ns_exec lan1 ping -c 3 -W 2 "$(overlay 2)" >/dev/null || lab_fail "no ping over the tunnel ($*)"
}

# tunnel <label> <secs>: iperf3 lan1 -> lan2 over the tunnel with a
# ping running alongside; logs Gbit/s and the ping p99.
tunnel() {
	local label=$1 secs=$2 gbps p99
	ns_bg lan2 iperf3-server.log iperf3 -s -1 -B "$(overlay 2)" >/dev/null
	sleep 0.5
	ns_exec lan1 ping -i 0.05 -c $((secs * 20 - 20)) "$(overlay 2)" >"$LAB_STATE/ping-$label" 2>&1 &
	local pp=$!
	gbps=$(ns_exec lan1 iperf3 -c "$(overlay 2)" -t "$secs" -J |
		awk -F: '/"sum_received"/ { s = 1 } s && /"bits_per_second"/ { gsub(/[ ,]/, "", $2); printf "%.2f", $2 / 1e9; exit }')
	wait "$pp" || true
	p99=$(grep -o 'time=[0-9.]*' "$LAB_STATE/ping-$label" | cut -d= -f2 | sort -n |
		awk '{ v[NR] = $1 } END { if (NR) printf "%.3f", v[int(NR * 0.99 + 0.5) > NR ? NR : int(NR * 0.99 + 0.5)] }')
	[ -n "$gbps" ] || lab_fail "$label: no iperf3 result"
	lab_log "BENCH tunnel $label: $gbps Gbit/s, ping p99 ${p99:-?} ms under load ($secs s)"
}

# offload_line <n>: lochnessd's socket log lines (GSO/GRO state).
offload_line() { grep -h 'udp .*recvmmsg/sendmmsg' "$LAB_LOGS/lochnessd-lan$1.log" | sed 's/^[^ ]* lochnessd: //' | paste -sd ';' -; }

start_nodes
grep -q 'GSO true, GRO true' "$LAB_LOGS/lochnessd-lan1.log" || lab_fail "GSO/GRO not both on by default: $(offload_line 1)"
lab_log "BENCH sockets default: $(offload_line 1)"
tunnel "GSO+GRO on" "$IPERF_SECS"

start_nodes LOCHNESS_DISABLE_GRO=1
grep -q 'GSO true, GRO false' "$LAB_LOGS/lochnessd-lan1.log" || lab_fail "LOCHNESS_DISABLE_GRO=1 did not turn GRO off: $(offload_line 1)"
lab_log "BENCH sockets LOCHNESS_DISABLE_GRO=1: $(offload_line 1)"
tunnel "GRO off" "$IPERF_SECS"

start_nodes LOCHNESS_DISABLE_GSO=1
grep -q 'GSO false, GRO true' "$LAB_LOGS/lochnessd-lan1.log" || lab_fail "LOCHNESS_DISABLE_GSO=1 did not turn GSO off: $(offload_line 1)"
lab_log "BENCH sockets LOCHNESS_DISABLE_GSO=1: $(offload_line 1)"
tunnel "GSO off" "$IPERF_SECS"

start_nodes LOCHNESS_DISABLE_GRO=1 LOCHNESS_DISABLE_GSO=1
grep -q 'GSO false, GRO false' "$LAB_LOGS/lochnessd-lan1.log" || lab_fail "both kill switches: $(offload_line 1)"
tunnel "GSO+GRO off" "$IPERF_SECS"

# --- GC rate of the sender over a long run.
gcs() { grep -c '^gc [0-9]' "$LAB_LOGS/lochnessd-lan$1.log" || true; }
start_nodes GODEBUG=gctrace=1
tx0=$(gcs 1) rx0=$(gcs 2)
tunnel "GC run (GSO+GRO on)" "$GC_SECS"
for side in "sender 1 $tx0" "receiver 2 $rx0"; do
	set -- $side
	n=$(($(gcs "$2") - $3))
	lab_log "BENCH gc $1: $n GC cycles over $GC_SECS s: $(awk -v n="$n" -v s="$GC_SECS" 'BEGIN { printf "%.2f", n / s }')/s"
done
lab_log "bench-udp ok"
