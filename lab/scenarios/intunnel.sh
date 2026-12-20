#!/usr/bin/env bash
# intunnel (plan 8 phase 1, DW-1.1 and DW-1.2): lochnessd's in-tunnel TCP
# listener on a real Linux TUN, beside a host sshd. lan2 runs OpenSSH's
# sshd on 0.0.0.0:22 and [::]:22 and lochnessd with the lab echo on
# in-tunnel :22 (--lab-echo-port 22), whose listener closes after its
# second connection (--lab-echo-conns 2). From lan1:
#   lan2's LAN address :22 is the host sshd (its SSH-2.0 banner)
#   lan2's overlay IPv4 :22 is the echo: 10 MiB back intact, and lan2's
#     log names lan1's overlay address as the source
#   lan2's overlay IPv6 :22 likewise (the second connection, which goes on
#     after the listener closed under it)
#   after the listener closed, lan2's overlay IPv4 and IPv6 :22 are the
#     host sshd again (the OS owns the port once more)
# socat is the client: it half-closes when its input ends and keeps
# reading the echo until the server closes.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

topo_lan 2
lab_server

# The host sshd on lan2, on both wildcards, before lochnessd starts.
ssh-keygen -q -t ed25519 -N '' -f "$LAB_STATE/sshd_host_key" >/dev/null
ns_bg lan2 sshd-lan2.log /usr/sbin/sshd -D -e -f /dev/null -h "$LAB_STATE/sshd_host_key" \
	-o ListenAddress=0.0.0.0:22 -o 'ListenAddress=[::]:22' -o PidFile=none >/dev/null
wait_for_log sshd-lan2.log "Server listening on :: port 22" 10
wait_for_log sshd-lan2.log "Server listening on 0.0.0.0 port 22" 10

DFLAGS[lan2]="--lab-echo-port 22 --lab-echo-conns 2"
lab_nodes lan1 lan2
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed
declare -A IP6
for n in lan1 lan2; do IP6[$n]=$(cli "$n" ip -6); done
lab_log "lan1 ${IP4[lan1]} ${IP6[lan1]}; lan2 ${IP4[lan2]} ${IP6[lan2]}"
ping_peer lan1 lan2 8
wait_for_log lochnessd-lan2.log "lab echo: listening on in-tunnel port 22" 5

# banner <from> <host>: the first line the TCP server at host:22 sends
# (the client sends nothing and half-closes at once).
banner() { ns_exec "$1" timeout 10 socat -T 5 -t 5 - "TCP:$2:22" </dev/null 2>/dev/null | head -n 1 | tr -d '\r'; }
is_sshd() {
	BANNER=$(banner "$1" "$2") || BANNER=
	[[ $BANNER == SSH-2.0-* ]]
}

LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 10 "lan2's LAN address :22 to answer as the host sshd" is_sshd lan1 "$(node_ip lan2)"
lab_log "lan1 -> lan2 LAN $(node_ip lan2):22: $BANNER (the host sshd)"

BLOB=$LAB_STATE/blob
head -c $((10 << 20)) /dev/urandom >"$BLOB"
WANT=$(sha256sum <"$BLOB" | cut -d' ' -f1)
# echo_ok <host> <what> <n> <source pattern>: 10 MiB through the echo at
# host:22 comes back intact, and lan2 logged connection n from the source
# (lan1's overlay address) with every byte echoed.
echo_ok() {
	local host=$1 what=$2 n=$3 got start=$SECONDS
	got=$(ns_exec lan1 timeout 120 socat -T 60 -t 60 - "TCP:$host:22" <"$BLOB" | sha256sum | cut -d' ' -f1) || true
	if [ "$got" != "$WANT" ]; then
		lab_dump lan1 lan2
		lab_fail "lan1 -> lan2 $what :22: the 10 MiB echo came back as $got, want $WANT"
	fi
	lab_log "lan1 -> lan2 $what :22: 10 MiB echoed intact in $((SECONDS - start)) s"
	wait_for_log lochnessd-lan2.log "lab echo: connection $n from ${4}:[0-9]+: $((10 << 20)) bytes echoed" 5
}
echo_ok "${IP4[lan2]}" "overlay IPv4 ${IP4[lan2]}" 1 "${IP4[lan1]}"
echo_ok "[${IP6[lan2]}]" "overlay IPv6 ${IP6[lan2]}" 2 "\\[${IP6[lan1]}\\]"
wait_for_log lochnessd-lan2.log "lab echo: listener closed after 2 connections" 5
grep -Eq "lab echo: connection 1 from ${IP4[lan1]}:[0-9]+$" "$LAB_LOGS/lochnessd-lan2.log" ||
	lab_fail "lan2 did not log lan1's overlay address as the source: $(grep 'lab echo' "$LAB_LOGS/lochnessd-lan2.log")"

# The listener is closed: mesh :22 is the host sshd's again.
for host in "${IP4[lan2]}" "[${IP6[lan2]}]"; do
	LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 10 "lan2 $host:22 to answer as the host sshd after the listener closed" is_sshd lan1 "$host"
	lab_log "lan1 -> lan2 $host:22 after Close: $BANNER (the host sshd)"
done
