#!/usr/bin/env bash
# ssh (plan 8 phases 4-6: DW-4.2 to DW-4.5, DW-5.1, DW-5.2, DW-6.1):
# lochness's mesh SSH on a real Linux TUN, lochnessd as root. lan2
# (tag:work) runs OpenSSH's sshd on 0.0.0.0:22 and [::]:22 and serves
# mesh SSH (sudo lochness up --ssh --ssh-users alice) to lan1, which the
# policy's ssh section grants alice and root on tag:work (the
# docs/install.md example's shape). From lan1, with OpenSSH's client
# (none auth: no keys):
#   beside the wildcard host sshd: lan2's LAN address :22 is the host
#     sshd (its host key), its overlay :22 is lochness (another key), and
#     lan2's status warns of the host sshd
#   a PTY exec and a PTY shell run as alice: uid, gid, groups, HOME, the
#     terminal hers with group tty and mode 0620, no descriptor beyond
#     stdio, nothing of the daemon's environment (LOCHNESSD_HOST_LOCK)
#   root (not allowed on lan2) and an unknown user get the identical
#     refusal
#   -W (direct-tcpip), -R (tcpip-forward), -A (agent) and -Y (X11) are
#     refused and audited
#   sftp fails until lan2 allows it (--ssh-allow-sftp; the policy grants
#     it), then works as alice and cannot read a root 0600 file
#   the audit lines (login, deny, refuse, start, end) reach lochnessd's
#     log and syslog (busybox syslogd, to a file)
#   after lan2's lochnessd restarts with no lochness up, SSH serves again
#     with the same host key (plan 8 row 17)
# Phase 5 (DW-5.1, DW-5.2), from lan1 with its own lochness config dir:
#   lochness ssh alice@lan2 pins lan2's published host key (the one
#     ssh-keyscan sees), binds its name and overlay address to its node
#     ID, and logs in with strict checking
#   lochness ssh-config's output works with plain ssh, scp (sftp) and
#     scp -O
#   after lan2's host key is replaced (key file removed, lochnessd
#     restarted): lochness ssh fails showing both fingerprints (checked
#     against ssh-keygen), plain ssh with the old config fails, ssh-config
#     fails and pins nothing new, its output still fails; after lochness
#     ssh --reset-host-key lan2, lochness ssh, plain ssh and scp work
# Phase 6 (DW-6.1):
#   a linked node is denied: lan3 joins a second server B, linked to A
#     with link add-static; A exports tag:work and lets the link reach it
#     on TCP 22 and 80 (a network rule opening port 22 grants no SSH).
#     From lan3, lan2's IPv6 :80 connects (the control) while its mesh :22
#     is dropped (neither lochness nor the host sshd answers), lochness
#     ssh refuses a linked peer, and policy check refuses link: in ssh
#   live revoke: a session lan1 holds open ends (reason "revoked") once
#     the policy loses its ssh section; lan1, no longer granted, is then
#     dropped at mesh :22 too (not handed to the host sshd), while lan2's
#     LAN address :22 is still the host sshd
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

topo_lan 3
lab_server

# The system log: busybox syslogd on /dev/log, to a file.
SYSLOG=$LAB_STATE/syslog
rm -f /dev/log
ns_bg lan2 syslogd.log syslogd -n -O "$SYSLOG" >/dev/null
lab_wait 5 "syslogd's /dev/log" test -S /dev/log

# alice, a person's account (the container's users are every
# namespace's): bash, a home, a usable shadow entry (adduser -D leaves
# '!', which locks her, as it would OpenSSH's).
id alice >/dev/null 2>&1 || adduser -D -s /bin/bash -u 1500 alice
sed -i 's/^alice:!:/alice:*:/' /etc/shadow
addgroup -S labssh 2>/dev/null || true
addgroup alice labssh
SECRET=/tmp/lab-root-secret
(umask 077 && echo "root only" >"$SECRET")

# The host sshd on lan2, on both wildcards, before lochnessd starts
# (intunnel.sh's): it keeps the LAN, lochness takes mesh :22.
ssh-keygen -q -t ed25519 -N '' -f "$LAB_STATE/sshd_host_key" >/dev/null
ns_bg lan2 sshd-lan2.log /usr/sbin/sshd -D -e -f /dev/null -h "$LAB_STATE/sshd_host_key" \
	-o ListenAddress=0.0.0.0:22 -o 'ListenAddress=[::]:22' -o PidFile=none >/dev/null
wait_for_log sshd-lan2.log "Server listening on :: port 22" 10
wait_for_log sshd-lan2.log "Server listening on 0.0.0.0 port 22" 10
SSHD_KEY=$(awk '{ print $1, $2 }' "$LAB_STATE/sshd_host_key.pub")

lab_nodes lan1 lan2
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed
node_id() { ns_exec inet "$SRV" nodes list --state "$LAB_STATE/server" | awk -v n="$1" '$2 == n {print $1}'; }
ID1=$(node_id lan1)
ID2=$(node_id lan2)
[[ $ID1 =~ ^[0-9]+$ && $ID2 =~ ^[0-9]+$ ]] || lab_fail "no node IDs in nodes list: $ID1 $ID2"
ns_exec inet "$SRV" nodes set-tags --state "$LAB_STATE/server" "$ID2" tag:work >/dev/null || lab_fail "set-tags lan2"
cat >"$LAB_STATE/policy.json" <<POLICY
{"rules": [{"src": ["*"], "dst": ["*"]}],
 "ssh": [{"src": ["node:$ID1"], "dst": ["tag:work"], "users": ["alice", "root"], "sftp": true}]}
POLICY
ns_exec inet "$SRV" policy set "$LAB_STATE/policy.json" --state "$LAB_STATE/server" >/dev/null || lab_fail "policy set"
cli lan2 up --ssh --ssh-users alice >/dev/null || lab_fail "lan2: up --ssh: $(cli lan2 status)"

T=${IP4[lan2]}
SSH=(ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
	-o PreferredAuthentications=none -o ConnectTimeout=10)
sshto() { ns_exec lan1 timeout 30 "${SSH[@]}" "$@"; }
serving() { sshto "alice@$T" true </dev/null 2>/dev/null; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 20 "lan2 to serve alice's SSH to lan1" serving
lab_log "lan1 -> alice@lan2 $T: logged in"

# Beside the wildcard host sshd: the LAN is the host sshd's, mesh :22
# lochness's, and lan2's status says so.
keyof() { ns_exec lan1 ssh-keyscan -T 5 -t ed25519 "$1" 2>/dev/null | awk '!/^#/ { print $2, $3 }'; }
LAN_KEY=$(keyof "$(node_ip lan2)")
MESH_KEY=$(keyof "$T")
[ "$LAN_KEY" = "$SSHD_KEY" ] || lab_fail "lan2's LAN :22 is not the host sshd: '$LAN_KEY' vs '$SSHD_KEY'"
[ -n "$MESH_KEY" ] && [ "$MESH_KEY" != "$SSHD_KEY" ] || lab_fail "lan2's mesh :22 answered with the host sshd's key: '$MESH_KEY'"
status_has lan2 '^warning: +a host sshd listens on port 22' || lab_fail "lan2's status lacks the host sshd warning: $(cli lan2 status)"
lab_log "lan2 LAN :22 is the host sshd, mesh :22 lochness ($(echo "x $MESH_KEY" | ssh-keygen -lf - | awk '{ print $2 }')); status warns"

# DW-4.2: a PTY exec as alice.
OUT=$(sshto -tt "alice@$T" 'echo "uid=$(id -u) gid=$(id -g) groups=$(id -G | tr " " ,) home=$HOME pwd=$(pwd)"; t=$(tty); echo "tty=$t $(stat -c "%U:%G %a" "$t")"; printf fds=; ls /proc/$$/fd | sort -n | tr "\n" " "; echo; env' </dev/null | tr -d '\r') ||
	lab_fail "alice's PTY exec failed: $OUT"
lab_log "alice's PTY exec: $(echo "$OUT" | head -3 | tr '\n' ';')"
want_line() { echo "$OUT" | grep -Eq "$1" || lab_fail "alice's session lacks /$1/: $OUT"; }
want_line "^uid=1500 gid=1500 groups=1500,[0-9]+ home=/home/alice pwd=/home/alice$"
GROUPS_OK=$(echo "$OUT" | grep -o 'groups=[0-9,]*' | tr ',' '\n' | grep -cx "$(getent group labssh | cut -d: -f3)" || true)
[ "$GROUPS_OK" = 1 ] || lab_fail "alice's groups lack labssh: $OUT"
want_line "^tty=/dev/pts/[0-9]+ alice:tty 620$"
want_line "^fds=0 1 2 $"
want_line "^USER=alice$"
want_line "^SSH_CONNECTION=${IP4[lan1]} [0-9]+ $T 22$"
if echo "$OUT" | grep -Eq '^(LOCHNESSD_HOST_LOCK|LAB_[A-Z_]*|GOCOVERDIR)='; then
	lab_fail "the daemon's environment reached alice's session: $OUT"
fi

# DW-4.2: a PTY shell (commands on its input).
OUT=$(printf 'echo shell-uid=$(id -u) shell-tty=$(stat -c %%a $(tty))\nexit 7\n' | sshto -tt "alice@$T" 2>&1 | tr -d '\r') && rc=0 || rc=$?
echo "$OUT" | grep -q '^shell-uid=1500 shell-tty=620$' || lab_fail "alice's PTY shell: $OUT"
[ "$rc" = 7 ] || lab_fail "alice's shell exit status $rc, want 7"
lab_log "alice's PTY shell: uid 1500, tty 620, exit 7"

# Uniform refusal (LogLevel INFO first: ssh keeps an option's first value,
# and hides banners below INFO): root
# (granted, but not allowed on lan2) and a user
# nobody has.
deny() { ns_exec lan1 timeout 30 ssh -o LogLevel=INFO "${SSH[@]:1}" "$1@$T" true </dev/null 2>&1 | tr -d '\r' | grep -v '^Warning' || true; }
D_ROOT=$(deny root)
D_NONE=$(deny nosuchuser)
[ "$D_ROOT" = "$D_NONE" ] || lab_fail "root and an unknown user were refused differently: '$D_ROOT' vs '$D_NONE'"
echo "$D_ROOT" | grep -q "lochness: permission denied" || lab_fail "the refusal: $D_ROOT"
lab_log "root and nosuchuser: the same refusal ($(echo "$D_ROOT" | head -1))"

# DW-4.3: forwarding, agent and X11 refused (XAuthLocation /bin/true: the
# image has no xauth, trusted -Y then sends fake data; untrusted -X would give up).
sshto -W 127.0.0.1:22 "alice@$T" </dev/null >/dev/null 2>&1 && lab_fail "-W (direct-tcpip) worked"
sshto -o ExitOnForwardFailure=yes -R 0:127.0.0.1:22 "alice@$T" true </dev/null >/dev/null 2>&1 && lab_fail "-R (tcpip-forward) worked"
OUT=$(ns_exec lan1 sh -c 'eval "$(ssh-agent -s)" >/dev/null; DISPLAY=:0 timeout 30 "$@"; rc=$?; ssh-agent -k >/dev/null; exit $rc' sh \
	"${SSH[@]}" -A -Y -o XAuthLocation=/bin/true "alice@$T" 'echo agent=${SSH_AUTH_SOCK:-none} display=${DISPLAY:-none}' </dev/null 2>/dev/null) ||
	lab_fail "the -A -X session failed: $OUT"
[ "$OUT" = "agent=none display=none" ] || lab_fail "agent or X11 forwarded: $OUT"
for what in 'channel="direct-tcpip"' 'request="tcpip-forward"' 'request="auth-agent-req@openssh.com"' 'request="x11-req"'; do
	wait_for_log lochnessd-lan2.log "ssh: refuse .*$what" 5
done
lab_log "-W, -R, -A and -Y refused and audited"

# DW-4.2: sftp only once lan2 allows it; as alice, so no root file.
sftp_ls() { ns_exec lan1 timeout 30 sftp -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	-o LogLevel=ERROR -o PreferredAuthentications=none -b - "alice@$T" <<<"$1" 2>&1; }
OUT=$(sftp_ls "ls /") && lab_fail "sftp worked before --ssh-allow-sftp: $OUT"
LAB_ON_TIMEOUT="lab_dump lan2" wait_for_log lochnessd-lan2.log 'ssh: refuse .* reason="sftp not allowed"' 5 || lab_fail "sftp before --ssh-allow-sftp: $OUT"
cli lan2 up --ssh-allow-sftp >/dev/null || lab_fail "lan2: up --ssh-allow-sftp"
sftp_ok() { sftp_ls "ls /home" >/dev/null; }
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 10 "sftp after --ssh-allow-sftp" sftp_ok
OUT=$(sftp_ls "get $SECRET $LAB_STATE/stolen") && lab_fail "sftp read root's 0600 file: $OUT"
[ ! -e "$LAB_STATE/stolen" ] || lab_fail "sftp copied root's 0600 file"
echo "$OUT" | grep -qi "permission denied" || lab_fail "sftp's refusal: $OUT"
lab_log "sftp: refused before --ssh-allow-sftp, then works as alice and cannot read $SECRET"

# DW-4.5: the audit lines in lochnessd's log and in syslog.
for what in 'ssh: login .*user="alice" uid=1500' 'ssh: deny .*user="root"' 'ssh: deny .*user="nosuchuser"' \
	'ssh: start .*pty=true' 'ssh: end .*reason="exit"' 'ssh: refuse .*request="tcpip-forward"' 'ssh: start .* sftp'; do
	wait_for_log lochnessd-lan2.log "$what" 5
	lab_wait 5 "syslog to have /$what/" grep -Eq "lochnessd(\[[0-9]+\])?: $what" "$SYSLOG"
done
lab_log "the audit lines reached lochnessd's log and syslog: $(grep -c 'lochnessd.*ssh: ' "$SYSLOG") lines"

# Row 17: SSH survives a daemon restart with no lochness up (the settings
# load at start; the stored node comes up again), with the same host key.
hostkey() { keyof "$T"; }
KEY1=$(hostkey)
[ -n "$KEY1" ] || lab_fail "no host key from lan2"
lab_stop "${PID[lan2]}" "lan2's lochnessd"
PID[lan2]=$(lab_daemon lan2 lochnessd-lan2-restart.log </dev/null)
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 30 "alice's SSH after lan2's restart, with no up" serving
KEY2=$(hostkey)
[ "$KEY1" = "$KEY2" ] || lab_fail "lan2's host key changed across the restart: $KEY1 -> $KEY2"
status_has lan2 '^ssh:.*on, users alice' || lab_fail "lan2's status after the restart: $(cli lan2 status)"
lab_log "after lan2's restart (no up): SSH serves alice with the same host key"

# Phase 5 (DW-5.1): lochness ssh from lan1 pins the key lan2 publishes
# and logs in with strict checking.
CFG=$LAB_STATE/lan1-config
mkdir -p "$CFG"
KH=$CFG/lochness/known_hosts
lssh() { ns_exec lan1 env XDG_CONFIG_HOME="$CFG" timeout 30 "$CLI" --socket "$(sock lan1)" ssh "$@"; }
lcfg() { ns_exec lan1 env XDG_CONFIG_HOME="$CFG" "$CLI" --socket "$(sock lan1)" ssh-config; }
fp() { echo "x $1" | ssh-keygen -lf - | awk '{ print $2 }'; }
publishes() {
	local st
	st=$(cli lan1 status --json 2>/dev/null) || return 1
	grep -qF "${1#ssh-ed25519 }" <<<"$st"
}
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 20 "lan1 to list lan2's host key" publishes "$KEY2"
OUT=$(lssh alice@lan2 'id -un' </dev/null 2>&1) || lab_fail "lochness ssh alice@lan2: $OUT"
grep -qx alice <<<"$OUT" || lab_fail "lochness ssh alice@lan2 ran as: $OUT"
grep -qF "pinned the SSH host key of lan2 (node $ID2): ssh-ed25519 $(fp "$KEY2")" <<<"$OUT" || lab_fail "no pin notice: $OUT"
[ "$(grep -v '^#' "$KH")" = "lochness-node-$ID2 $KEY2" ] || lab_fail "the pin is not lan2's scanned key: $(cat "$KH") vs $KEY2"
grep -qx "# lochness-name \"lan2\" $ID2" "$KH" && grep -qx "# lochness-addr $T $ID2" "$KH" ||
	lab_fail "lan2's name and address are not bound to node $ID2: $(cat "$KH")"
[ "$(stat -c %a "$KH")" = 600 ] || lab_fail "known_hosts mode $(stat -c %a "$KH")"
OUT=$(lssh lan2 -l alice -T 'echo again' </dev/null 2>&1) || lab_fail "the second lochness ssh: $OUT"
[ "$OUT" = again ] || lab_fail "the second lochness ssh said: $OUT"
lab_log "lochness ssh alice@lan2: pinned lan2's key ($(fp "$KEY2")), logged in as alice"

# DW-5.2: ssh-config's output with plain ssh and scp.
lcfg >"$LAB_STATE/ssh_config" 2>"$LAB_STATE/ssh_config.err" || lab_fail "ssh-config: $(cat "$LAB_STATE/ssh_config.err")"
grep -q '^Host lan2$' "$LAB_STATE/ssh_config" || lab_fail "ssh-config has no lan2 block: $(cat "$LAB_STATE/ssh_config")"
plain() { ns_exec lan1 timeout 30 "$1" -F "$2" -o BatchMode=yes -o ConnectTimeout=10 "${@:3}" </dev/null; }
OUT=$(plain ssh "$LAB_STATE/ssh_config" alice@lan2 'id -un' 2>&1) || lab_fail "plain ssh with ssh-config: $OUT"
[ "$OUT" = alice ] || lab_fail "plain ssh with ssh-config ran as: $OUT"
echo "scp payload" >"$LAB_STATE/scp-src"
chmod 644 "$LAB_STATE/scp-src"
rm -f /home/alice/scp-sftp /home/alice/scp-legacy
plain scp "$LAB_STATE/ssh_config" "$LAB_STATE/scp-src" alice@lan2:scp-sftp 2>&1 || lab_fail "scp (sftp) with ssh-config"
plain scp "$LAB_STATE/ssh_config" -O "$LAB_STATE/scp-src" alice@lan2:scp-legacy 2>&1 || lab_fail "scp -O with ssh-config"
for f in scp-sftp scp-legacy; do
	[ "$(cat /home/alice/$f)" = "scp payload" ] || lab_fail "/home/alice/$f: $(cat /home/alice/$f 2>&1)"
	[ "$(stat -c %U /home/alice/$f)" = alice ] || lab_fail "/home/alice/$f is not alice's"
done
lab_log "ssh-config: plain ssh, scp and scp -O reach alice@lan2 with the pinned key"

# DW-5.1, DW-5.2: lan2's host key replaced.
lab_stop "${PID[lan2]}" "lan2's lochnessd"
rm -f "$LAB_STATE/lan2-state/ssh_host_ed25519_key"
PID[lan2]=$(lab_daemon lan2 lochnessd-lan2-newkey.log </dev/null)
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 30 "alice's SSH after lan2's new host key" serving
KEY3=$(hostkey)
[ -n "$KEY3" ] && [ "$KEY3" != "$KEY2" ] || lab_fail "lan2's host key did not change: $KEY3"
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 20 "lan1 to list lan2's new host key" publishes "$KEY3"
cp "$KH" "$LAB_STATE/known_hosts.before"
OUT=$(lssh alice@lan2 true </dev/null 2>&1) && lab_fail "lochness ssh accepted lan2's changed key: $OUT"
for want in "the SSH host key of lan2 (node $ID2) has changed" "pinned:    ssh-ed25519 $(fp "$KEY2")" \
	"published: ssh-ed25519 $(fp "$KEY3")" "lochness ssh --reset-host-key lan2"; do
	grep -qF "$want" <<<"$OUT" || lab_fail "the changed-key refusal lacks '$want': $OUT"
done
OUT=$(plain ssh "$LAB_STATE/ssh_config" alice@lan2 true 2>&1) && lab_fail "plain ssh accepted lan2's changed key"
grep -qi "host key verification failed" <<<"$OUT" || lab_fail "plain ssh's refusal: $OUT"
lcfg >"$LAB_STATE/ssh_config2" 2>"$LAB_STATE/ssh_config2.err" && lab_fail "ssh-config succeeded after the key change"
grep -qF "published: ssh-ed25519 $(fp "$KEY3")" "$LAB_STATE/ssh_config2.err" || lab_fail "ssh-config's report: $(cat "$LAB_STATE/ssh_config2.err")"
cmp -s "$KH" "$LAB_STATE/known_hosts.before" || lab_fail "the pin changed without a reset: $(cat "$KH")"
plain ssh "$LAB_STATE/ssh_config2" alice@lan2 true >/dev/null 2>&1 && lab_fail "plain ssh accepted the changed key after ssh-config ran again"
lab_log "lan2's new key ($(fp "$KEY3")): lochness ssh, plain ssh and ssh-config refuse it, the pin unchanged"

OUT=$(lssh --reset-host-key lan2 2>&1) || lab_fail "lochness ssh --reset-host-key lan2: $OUT"
[ ! -s "$KH" ] || lab_fail "the pin survived the reset: $(cat "$KH")"
OUT=$(lssh alice@lan2 'id -un' </dev/null 2>&1) || lab_fail "lochness ssh after the reset: $OUT"
grep -qx alice <<<"$OUT" || lab_fail "lochness ssh after the reset ran as: $OUT"
[ "$(grep -v '^#' "$KH")" = "lochness-node-$ID2 $KEY3" ] || lab_fail "the new pin: $(cat "$KH")"
lcfg >"$LAB_STATE/ssh_config3" 2>/dev/null || lab_fail "ssh-config after the reset"
OUT=$(plain ssh "$LAB_STATE/ssh_config3" alice@lan2 'id -un' 2>&1) || lab_fail "plain ssh after the reset: $OUT"
OUT=$(plain ssh "$LAB_STATE/ssh_config" alice@lan2 'id -un' 2>&1) || lab_fail "plain ssh with the first config after the reset: $OUT"
plain scp "$LAB_STATE/ssh_config3" "$LAB_STATE/scp-src" alice@lan2:scp-after 2>&1 || lab_fail "scp after the reset"
[ "$(cat /home/alice/scp-after)" = "scp payload" ] || lab_fail "/home/alice/scp-after"
lab_log "after --reset-host-key lan2: lochness ssh pinned $(fp "$KEY3"); plain ssh and scp work"


LAN2_LOG=lochnessd-lan2-newkey.log # lan2's lochnessd since its key was replaced

# DW-6.1: a linked node is denied. Server B (its own state, key, /48 and
# IPv4 pool) on $INET_IP2 with lan3; A and B linked with add-static as in
# link-direct.sh. A exports tag:work (lan2) and lets the link reach it on
# TCP 22 and 80; B exports lan3 and lets it reach A's shared nodes.
SB=$LAB_STATE/srvB
ns_exec inet "$SRV" init --state "$SB" --ipv4-pool 10.77.0.0/24 >/dev/null || lab_fail "init B"
(umask 077 && ns_exec inet "$SRV" preauthkey create --reusable --state "$SB" >"$LAB_STATE/authB") || lab_fail "preauthkey B"
link_self() { ns_exec inet "$SRV" link list --state "$1" | awk '/^this server:/ {sub(",", "", $4); print $4, $6}'; }
read -r KA PA <<<"$(link_self "$LAB_STATE/server")"
read -r KB PB <<<"$(link_self "$SB")"
[ -n "$PA" ] && [ -n "$PB" ] || lab_fail "link list gave no key or prefix"
ns_bg inet serverB.log "$SRV" serve --state "$SB" --listen "$INET_IP2:$PORT" --derp-region-id 901 >/dev/null
wait_for_log serverB.log "serving on $INET_IP2:$PORT, server key $KB" 10
URL=http://$INET_IP2:$PORT lab_join lan3 "$LAB_STATE/authB"
srvlink() { ns_exec inet "$SRV" link "$@" >/dev/null || lab_fail "link $*"; }
srvlink add-static --state "$LAB_STATE/server" b --peer-key "$KB" --url "http://$INET_IP2:$PORT" --prefix "$PB"
srvlink export --state "$LAB_STATE/server" b tag:work
srvlink allow --state "$LAB_STATE/server" b --src link:b --dst tag:work --ports 22,80 --proto tcp
ns_exec inet "$SRV" nodes set-tags --state "$SB" 1 tag:shared >/dev/null || lab_fail "set-tags lan3"
srvlink add-static --state "$SB" a --peer-key "$KA" --url "http://$INET_IP:$PORT" --prefix "$PA"
srvlink export --state "$SB" a tag:shared
srvlink allow --state "$SB" a --src tag:shared --dst link:a
wait_for_log server.log "link b: connected to http://$INET_IP2:$PORT: 1 imported" 15
wait_for_log serverB.log "link a: connected to http://$INET_IP:$PORT: 1 imported" 15
LAB_ON_TIMEOUT="lab_dump lan2 lan3" lab_wait 15 "lan3 to list lan2.a" status_has lan3 '^peer: +lan2\.a '
LAB_ON_TIMEOUT="lab_dump lan2 lan3" lab_wait 15 "lan2 to list lan3.b" status_has lan2 '^peer: +lan3\.b '
T6=$(cli lan2 ip -6)
ns_bg lan2 iperf3-lan2-80.log iperf3 -s --forceflush -p 80 -B "$T6" >/dev/null
wait_for_log iperf3-lan2-80.log "Server listening on 80" 10
tcp80() { ns_exec lan3 iperf3 -c "$T6" -p 80 -t 1 --connect-timeout 2000 >/dev/null 2>&1; }
LAB_ON_TIMEOUT="lab_dump lan2 lan3" lab_wait 15 "lan3 -> lan2.a [$T6]:80 to connect" tcp80
# ConnectTimeout first: ssh keeps an option's first value.
OUT=$(ns_exec lan3 timeout 30 ssh -o ConnectTimeout=5 "${SSH[@]:1}" "alice@$T6" true </dev/null 2>&1) &&
	lab_fail "lan3 (linked) logged in to lan2: $OUT"
grep -qi "timed out" <<<"$OUT" || lab_fail "lan3's mesh :22 to lan2 was not dropped: $OUT"
L3=$(cli lan3 ip -6)
SAW=$(grep -F "$L3" "$LAB_LOGS/$LAN2_LOG" | grep 'ssh: ' || true)
[ -z "$SAW" ] || lab_fail "lan2's SSH server saw lan3: $SAW"
OUT=$(ns_exec lan3 env XDG_CONFIG_HOME="$LAB_STATE/lan3-config" "$CLI" --socket "$(sock lan3)" ssh alice@lan2.a true </dev/null 2>&1) &&
	lab_fail "lochness ssh to a linked peer worked: $OUT"
grep -q "is a node of a linked network" <<<"$OUT" || lab_fail "lochness ssh lan2.a: $OUT"
cat >"$LAB_STATE/policy-link.json" <<'POLICY'
{"rules": [{"src": ["*"], "dst": ["*"]}], "ssh": [{"src": ["link:b"], "dst": ["tag:work"], "users": ["alice"]}]}
POLICY
OUT=$(ns_exec inet "$SRV" policy check "$LAB_STATE/policy-link.json" 2>&1) && lab_fail "policy check took link: in ssh: $OUT"
grep -q 'link:' <<<"$OUT" || lab_fail "policy check's refusal of link: in ssh: $OUT"
lab_log "lan3 (linked, TCP 22 and 80 allowed): :80 connects, mesh :22 dropped; lochness ssh and policy check refuse links"

# DW-4.4, DW-6.1: live revoke. lan1 holds a session open; the policy
# loses its ssh section; the session ends within one netmap.
HELD=$(ns_bg lan1 held-session.log timeout 120 "${SSH[@]}" "alice@$T" 'echo held; sleep 100' </dev/null)
wait_for_log held-session.log '^held$' 15
echo '{"rules": [{"src": ["*"], "dst": ["*"]}]}' >"$LAB_STATE/policy-nossh.json"
revoked=$(date +%s)
ns_exec inet "$SRV" policy set "$LAB_STATE/policy-nossh.json" --state "$LAB_STATE/server" >/dev/null || lab_fail "policy set (no ssh)"
held_gone() { ! kill -0 "$HELD" 2>/dev/null; }
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 20 "the held session to end after the revoke" held_gone
wait_for_log "$LAN2_LOG" 'ssh: end .*reason="revoked"' 5
lab_log "the held session ended $(($(date +%s) - revoked)) s after policy set dropped the ssh section (reason revoked)"
dropped() {
	local out
	out=$(ns_exec lan1 timeout 30 ssh -o ConnectTimeout=3 "${SSH[@]:1}" "alice@$T" true </dev/null 2>&1) && return 1
	grep -qi "timed out" <<<"$out"
}
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 20 "lan1's mesh :22 to lan2 to be dropped" dropped
[ "$(keyof "$(node_ip lan2)")" = "$SSHD_KEY" ] || lab_fail "lan2's LAN :22 is no longer the host sshd"
lab_log "after the revoke lan1's mesh :22 is dropped (no host sshd behind it); the LAN still reaches the host sshd"
