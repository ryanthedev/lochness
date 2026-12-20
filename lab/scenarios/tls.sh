#!/usr/bin/env bash
# tls (plan 3 DW-2.3): lochness-server serves HTTPS (control and the DERP
# relay) with a certificate from the lab CA (lab/testdata/tls). Nodes a and
# b, each behind its own hard NAT so their only path is the relay, join
# with `lochness up --server https://... --tls-ca` and no --server-key:
# the server key fetched over verified TLS is pinned, both relay over TLS
# DERP (advertised as https) and ping each other. lan1 is refused without
# the CA (system roots), with another CA, and, with the CA, when its
# --server-key does not match the server's key (refused, both
# fingerprints, retried against the pin).
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

FIX=$LAB_DIR/testdata/tls
TLSDIR=$LAB_STATE/tls
mkdir -p "$TLSDIR"
cp "$FIX/ca.pem" "$FIX/other-ca.pem" "$FIX/server.pem" "$TLSDIR/"
(umask 077 && cp "$FIX/server.key" "$TLSDIR/server.key")
URL=https://$INET_IP:$PORT

topo_nat hard a b
topo_lan 1
lab_server_init
ns_bg inet server.log "$SRV" serve --state "$LAB_STATE/server" --listen "$INET_IP:$PORT" \
	--tls-cert "$TLSDIR/server.pem" --tls-key "$TLSDIR/server.key" >/dev/null
wait_for_log server.log "serving on $INET_IP:$PORT, server key $SKEY" 10

# tls_up <node> <args>...: lochness up on $URL with the pre-auth key.
tls_up() {
	local n=$1
	shift
	cli "$n" up --server "$URL" --authkey-file "$LAB_STATE/authkey" --hostname "$n" "$@" 2>&1
}

for n in a b; do
	PID[$n]=$(lab_daemon "$n" </dev/null)
	UP_OUT=$(tls_up "$n" --tls-ca "$TLSDIR/ca.pem") || {
		lab_dump "$n"
		lab_fail "$n: lochness up over TLS failed: $UP_OUT"
	}
	lab_log "$n: $UP_OUT"
	grep -q "on $URL" <<<"$UP_OUT" || lab_fail "$n: not up on $URL: $UP_OUT"
	pin=$(grep -o '"server_key": *"[^"]*"' "$LAB_STATE/$n-state/state.json" | grep -o 'mkey:[0-9a-f]*')
	[ "$pin" = "$SKEY" ] || lab_fail "$n: pinned '$pin', want the key fetched over TLS $SKEY"
	grep -q '"tls_ca"' "$LAB_STATE/$n-state/state.json" || lab_fail "$n: the CA is not stored with the registration"
done
for n in a b; do
	wait_for_log "lochnessd-$n.log" "derp region 900 \(900a\): connected" 15
	IP4[$n]=$(cli "$n" ip -4)
done
ping_peer a b
ping_peer b a
for n in a b; do
	path=$(cli "$n" status | awk '/^peer:/ {print $(NF-1)}')
	[ "$path" = "derp(900)" ] || lab_fail "$n: peer path '$path', want derp(900) (TLS DERP)"
done
lab_log "a and b pinned $SKEY over TLS and relay over TLS DERP"

PID[lan1]=$(lab_daemon lan1 </dev/null)
for ca in "" "$TLSDIR/other-ca.pem"; do
	args=()
	[ -z "$ca" ] || args=(--tls-ca "$ca")
	if out=$(tls_up lan1 "${args[@]}"); then
		lab_fail "lan1 came up with ${ca:-the system roots}: $out"
	fi
	grep -qi "certificate" <<<"$out" || lab_fail "lan1 with ${ca:-the system roots}: no certificate error: $out"
	lab_log "lan1 refused with ${ca:-the system roots}: $(head -1 <<<"$out")"
done
[ ! -e "$LAB_STATE/lan1-state/state.json" ] || ! grep -q node_id "$LAB_STATE/lan1-state/state.json" ||
	lab_fail "a refused TLS server left a registration: $(cat "$LAB_STATE/lan1-state/state.json")"

WRONG=mkey:$(printf '5a%.0s' $(seq 32))
if out=$(tls_up lan1 --tls-ca "$TLSDIR/ca.pem" --server-key "$WRONG"); then
	lab_fail "lan1 came up with a wrong pinned key: $out"
fi
grep -q "server key changed: pinned $WRONG, server now offers $SKEY" <<<"$out" ||
	lab_fail "lan1: want the key change with both fingerprints: $out"
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1 retrying against its pin" status_has lan1 'Starting|key'
lab_log "lan1 with a wrong pin over verified TLS: refused, both fingerprints shown"
if grep -rqF "$AUTH" "$LAB_LOGS"; then
	lab_fail "the auth key appears in a log: $(grep -rlF "$AUTH" "$LAB_LOGS")"
fi
lab_log "tls ok"
