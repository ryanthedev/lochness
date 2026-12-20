# lochness lab

A scripted Linux lab that runs on the Mac through the **already running**
podman machine (or directly on a Linux host). Each scenario builds a small
network out of network namespaces: an "internet", nodes on a shared LAN, and
nodes behind NAT routers of three kinds. It also measures coverage of
Linux-only code.

Lab-only, never shipped: `lab/`, `cmd/labnat`, `cmd/labstun`, `cmd/labdns`.

## Running

```sh
lab/run.sh smoke              # one scenario
lab/run.sh smoke natclass     # several, in order, in one container
lab/run.sh all                # every scenario (also: make lab)
lab/run.sh cover              # Linux coverage run (also: make lab-cover)
lab/selftest.sh               # host-only checks of run.sh and lib/cover.sh (also: make lab-selftest)
```

`run.sh` cross-compiles on the host (`make build-linux build-lab`, plus one
Linux test binary per package with tests), builds the lab image if its tag is
missing, and runs `lab/lib/entry.sh <scenario>...` in
`podman run --rm --init --privileged --network none`. `lab/` and `bin/linux-$ARCH/`
are mounted read-only at `/lab` and `/opt/lochness/bin`; cover mode also
mounts the repo read-only at `/src` and the coverage directories writable.

**run.sh never starts, stops or reconfigures the podman machine.** It only
asks `podman info` whether the machine is up. If the machine is down, start
it yourself (`podman machine start`).

| Exit code | Meaning |
|---|---|
| 0 | every scenario passed (cover: profiles written) |
| 1 | a scenario or a test binary failed |
| 2 | usage error (unknown scenario, bad arguments) |
| 3 | **no podman**: the executable is missing, or `podman info` fails (machine not running, socket missing) |
| 4 | the lab image could not be built (usually offline: it needs the network once) |
| 5 | the host build (binaries or test binaries) failed |
| 6 | `LAB_DIRECT=1` without root |
| 7 | the lab lock stayed held for `LAB_LOCK_WAIT` seconds, by another live `lab/run.sh` or without an owner file ([The lab lock](#the-lab-lock)) |

| Variable | Effect |
|---|---|
| `LOCHNESS_PODMAN` | podman executable (default `podman`). `LOCHNESS_PODMAN=/nonexistent lab/run.sh smoke` exits 3 without touching anything |
| `LAB_DIRECT=1` | run on this Linux host, no podman (see below) |
| `LAB_NO_BUILD=1` | skip the host build and use what is already in `bin/linux-$ARCH/` |
| `LAB_KEEP=1` | leave each scenario's namespaces up after it ends; the next scenario's start removes them |
| `LAB_IMAGE` | run this image instead of building `lab/Containerfile` |
| `ARCH` | `arm64` or `amd64`; default: the podman host's arch (`uname -m` in direct mode) |
| `LAB_TEST_TIMEOUT` | per-test-binary timeout in `cover` mode (default `10m`; the slowest binary, internal/e2e, takes about 3 min) |
| `LAB_LOCK_DIR` | the lock a run holds (default `bin/.lab-lock`: one run per checkout, since every run rewrites `bin/linux-$ARCH/test` and `bin/covdata-linux`). Give every checkout the same path for one run per machine |
| `LAB_LOCK_WAIT` | seconds a run waits for a held lock before exit 7 (default 300, under the 600 s Bash tool cap). See [The lab lock](#the-lab-lock) |

### The lab lock

A run holds `LAB_LOCK_DIR` from before its podman checks until its last
command has ended. Whoever creates the directory holds it, and its `owner`
file names the run (pid and process start time, read in UTC and the C locale
so runs in any `TZ` or `LANG` agree). What it guarantees, for
runs that use the same path:

- **One holder at a time.** A lock whose owner is gone (a dead pid, or a pid
  reused by a later process) is taken over by one waiter only: it renames the
  owner file away first, which only one waiter can do, re-checks that owner,
  and then renames the directory away. `lab/selftest.sh` starts three runs at
  once on a stale lock and checks that none overlap.
- **A run removes only its own lock.** On exit it removes the directory only
  while `owner` still names it.
- **The lock outlives the container.** TERM, INT or HUP to `run.sh` alone is
  passed on to `podman run` as TERM, and `run.sh` waits for it to end before
  it frees the lock; `--init` makes the container stop on that TERM.

What it does not cover:

- A signal during a host step (`make`, `go test -c`, `podman info`) waits
  for that step to finish, since bash runs traps only between foreground
  commands.
- `kill -9` of `run.sh` frees nothing: the lock stays with a dead owner and
  the next run takes it over, even if the container is still running.
- A lock with no `owner` file is never taken over. It is a run between its
  `mkdir` and renaming its `owner.tmp` into place, or a run killed
  in that instant or mid-takeover. Waiters wait, then exit 7 saying so;
  remove the directory if no `lab/run.sh` is running.
- Runs with different `LAB_LOCK_DIR` paths do not see each other.
- A run started with `&` from a non-interactive script ignores INT, so
  stop it with TERM (`kill <pid>`), not INT.

### Offline

The image (`lab/Containerfile`: alpine 3.22 + bash, iproute2, iptables,
tcpdump, iperf3, strace) is tagged `localhost/lochness-lab:<hash of the
Containerfile>` and built only when that tag is missing. After one online
build the lab runs offline; editing the Containerfile needs the network
again. The image has no Go toolchain.

## Scenarios

| Scenario | Checks |
|---|---|
| `smoke` | two LAN nodes and the internet namespace ping each other; a `resolv.conf` in `$(ns_etc lan1)` is seen by lan1 only |
| `natclass` | `labnat` reports `EIM` behind the easy router and `EDM` behind the hard one, each mapped to its router's WAN address; behind the blocked router labnat gets no STUN reply (exit 3) while the easy node, asking the same responders in the same run, does; TCP 443 from the blocked node to the internet works |
| `static-mesh` | three LAN nodes run `lochnessd --static-peers` on a real TUN (keys from `--print-node-key`) and ping each other's overlay addresses; each TUN's addresses and routes are checked; a second lochnessd in lan1's namespace (same TUN, or another TUN and state dir, static or daemon mode) is refused by the host lock and lan1 keeps its rule, table and pings. Each namespace gets its own host lock (`LOCHNESSD_HOST_LOCK=$LAB_STATE/<ns>.host.lock`, set by `ns_exec`/`ns_bg`) |
| `register` | `lochness-server` in `inet`; three LAN nodes run `lochnessd` and join with `lochness up` and one reusable pre-auth key (lan1 reads it with `--authkey -`, the others with `--authkey-file`); each lists 2 peers within 3 poll intervals, all pairs ping, and a restarted lan1 comes back on its own. The lab has no `lochness` group, so it also checks the 0600 root-only socket fallback and its warning |
| `expiry` | two LAN nodes join; `nodes expire` through the admin API (unix socket, an API key from `apikey create`) drops lan2 from lan1 within 5 s and shows lan2 the "node key expired" warning; `lochness up --force-reauth` brings lan2 back with the same ID and address and a new node key, and the pair pings; no key appears in a log |
| `stream` | the netmap stream on real TUNs: a fourth node joins and every pair pings within 5 s; `nodes delete` drops it from every peer within 5 s; pings survive a server restart and the nodes resync |
| `scale` | idle Noise map streams (1k and 10k): heap+stack per stream at most 64 KiB |
| `bench-udp` | connmgr's recvmmsg receive at 0 allocs/op, batchconn packets per second by batch size, iperf3 and ping p99 through two real TUNs with GSO/GRO on and off, GC cycles per second |
| `derp-hard` | nodes `a` and `b` behind hard NATs talk only through the server's embedded DERP relay: they ping, and `lochness status` shows `derp(900)` |
| `derp-blocked` | the same with `a` behind the UDP-blocked router and `lan1` public |
| `direct-lan` | `lan1` and `lan2` on the server's LAN reach `direct(<LAN address>:PORT)` within 15 s of joining, with a last pong in the JSON status, and ping. The server's STUN responder (`serve --stun-port`, default 3478) answers on `inet` |
| `punch-easy` | `a` and `b`, each behind an easy NAT, start on the relay (`path derp(900)` logged first) and reach `direct(<the other router's WAN address>:PORT)` within 10 s of the last join, then ping |
| `punch-matrix` | five pairs on one server (lan, easy+easy, easy+hard, hard+hard, blocked+lan) all ping both ways; lan and easy+easy must be direct within 15 s, blocked+lan must stay on `derp(900)`; prints a table of every pair's paths |
| `failover` | a direct LAN pair; an iptables drop of the UDP between them moves both to `derp(900)` within 10 s while overlay pings (5 a second) stop for under 10 s; after the rule is removed both are direct again |
| `roam` | a direct LAN pair; `lan1`'s address changes (old removed, `203.0.113.200` added) with lochnessd left running: within 15 s `lan2` is direct to the new address and both ping; lan1 logged the link change, the UDP rebind, the relay redial and the stream reopen, and its process is the same |
| `ios-derp-peer` | with no arguments (as `lab/run.sh` runs it): lan2 with all its outgoing UDP dropped (DNS excepted) reaches lan1 only over `derp(900)`, both ways, and they ping. With arguments it is the host-side DERP-only peer for testing the iPhone over DERP (`--check`, `--up`, ...; `--help` lists them) |
| `dns` | MagicDNS on real TUNs: lochnessd manages each node's `resolv.conf` (header, the server's DNS address read from its log, `search lochness.internal`, the original options kept); from lan1 `lan2`, `lan2.lochness.internal` and `LAN2.lochness.internal` resolve and ping, `example.test` resolves through the upstream (`labdns` in inet), `nslookup` at the service address answers, the service address is routed into the TUN and 100.100.100.100 is not; `lochness down` restores the original file and removes the route |
| `subnet` | lan1 advertises the LAN 10.0.1.0/24 behind its eth1 (a host at 10.0.1.5 without lochness, FORWARD policy DROP on lan1) and lan2 runs `--accept-routes`: lan2 cannot ping the host before `routes approve`, then reaches it (ping, TCP 22 and 80); a policy allowing lan2 only 10.0.1.0/24 TCP 80 keeps host:80 and drops host:22 and lan1's own overlay address :80; after `routes revoke` lan2 cannot reach host:80 within 6 s |
| `exit` | lan1 offers itself as an exit node (approved), with an unadvertised LAN host (192.168.7.5) and an approved subnet route host (10.9.0.5) behind it; cl, behind its own NAT router with `rp_filter=1` and `lochnessd --max-flows 1024`, is granted only `"internet"` and uses lan1: cl resolves example.com and reaches the internet host 8.8.8.8 through lan1 (8.8.8.8 sees lan1's address) while no port-53 packet leaves cl's uplink; lan1's overlay address, its LAN host and its subnet route host time out; a long-lived UDP flow loses no reply during 5000 short UDP flows and a TCP download completes; with lan1 down cl cannot reach 8.8.8.8 and nothing to it leaves cl's uplink, its status still answers, and `--exit-node ""` reaches 8.8.8.8 directly (plan 3 DW-7.1, 7.2, 7.8, 7.9). Written, not yet run by its author |
| `intunnel` | lochnessd's in-tunnel TCP listener on a real TUN beside a host sshd (plan 8 Phase 1): lan2 runs OpenSSH's sshd on `0.0.0.0:22` and `[::]:22` and `lochnessd --lab-echo-port 22 --lab-echo-conns 2`. From lan1, lan2's LAN address :22 is the host sshd; its overlay IPv4 and IPv6 :22 are the in-tunnel echo (10 MiB each, back intact through `socat`, lan2 logging lan1's exact overlay source); after the second connection the echo's listener closes and overlay :22 is the host sshd again |
| `ssh` | mesh SSH on real TUNs, lochnessd as root (plan 8 Phases 4-6). lan2 (`tag:work`) runs OpenSSH's sshd on `0.0.0.0:22` and `[::]:22` and `lochness up --ssh --ssh-users alice`; the policy's `ssh` section grants lan1 `alice` and `root` on `tag:work`. From lan1: lan2's LAN :22 is the host sshd and its mesh :22 lochness (different host keys), and lan2's status warns of the host sshd; a PTY exec and shell run as alice (uid, gid, groups, HOME, tty mode 0620, only fds 0-2, none of the daemon's environment); root (not allowed on lan2) and an unknown user get the identical refusal; `-W`, `-R`, `-A`, `-Y` are refused and audited; sftp only after `--ssh-allow-sftp`, as alice, and it cannot read a root 0600 file; the audit lines reach lochnessd's log and syslog (busybox syslogd); SSH serves again after a restart with no `up`, same host key. `lochness ssh` pins lan2's key and logs in; `lochness ssh-config` works with plain `ssh`, `scp` and `scp -O`; after lan2's key is replaced all of them fail (both fingerprints shown) until `--reset-host-key`. lan3 on a second server B, linked to A with A's link rule opening TCP 22 and 80 to `tag:work`: lan3 reaches lan2's IPv6 :80 but its mesh :22 is dropped, `lochness ssh` refuses a linked peer and `policy check` refuses `link:` in `ssh`. Live revoke: a session lan1 holds ends (`reason="revoked"`) once the policy loses its `ssh` section, after which lan1's mesh :22 is dropped while the LAN still reaches the host sshd |
| `link-direct` | two servers in `inet` (A on `$INET_IP`, B on `$INET_IP2`), lan1 on A and lan2 on B, linked with `link add-static` on both sides (plan 7 Phase 1). Each exports `tag:shared` and allows ICMP and TCP 80 from the link. The pair lists `lan2.b` / `lan1.a`, pings over IPv6 both ways and reaches `direct(...)`. TCP 80 connects and TCP 22 is dropped both ways, and `link remove` on A takes the peers out of both netmaps |
| `link-revoke` | two servers in `inet`, lan1 on A and lan2 on B, linked with the real CLI against the running servers (plan 7 Phase 2): A runs `link invite b`, B `link accept CODE --name a --confirm KA` (active on B), and A shows `b` pending with B's key while nothing crosses, until `link confirm b KB`. Each exports `tag:shared` and allows ICMP from the link. The pair pings over IPv6 both ways; then `link remove b` on A while lan1 pings lan2 every 0.2 s: the last reply comes within 3 s, both netmaps drop the peer, and B logs the unlink |
| `link-roam` | `roam` with the peer across a link (plan 7 Phase 3): two servers in `inet`, lan1 on A and lan2 on B, linked with `link add-static` as in `link-direct`, both direct. lan1's address changes (old removed, `203.0.113.200` added) with lochnessd left running: within 20 s lan2's netmap lists lan1.a at the new address (an `endpoints` element of `status --json`, so it came over the link, not from WireGuard roaming), lan2 is direct to it, lan1 is direct to lan2 again, and both ping over IPv6. B connected its feed from A once: the endpoint crossed as an Upsert on the feed that was up (no redial, no resync) |
| `link-derp-hard` | relay forwarding between linked servers (plan 7 Phase 4): two servers in `inet` (A region 900, B region 901) linked with `link add-static`, node a on A and node b on B each behind its own hard NAT, so the only path is a, A's relay, the link's relay connection, B's relay, b. They ping over IPv6 both ways, `lochness status` shows each side's own relay (`derp(900)` on a, `derp(901)` on b), and after 130 s idle each way (`LINK_IDLE`) pings still get through |
| `link-dns` | names and relay-only across a link (plan 7 Phase 5): two linked servers in `inet` (A region 900, B region 901), lan1 on A and lan2 on B on the open LAN, A's link relay-only from the start; each node's `resolv.conf` names `labdns` with `options ndots:2`. lan1 resolves and pings `lan2.b.lochness.internal` and `lan2.b` (IPv6; no A record), lan2 `lan1.a.lochness.internal` and `lan1.a`; neither has endpoints for the other and both paths stay on the relays (`derp(900)`, `derp(901)`) though UDP is open. A hostile B (final review 1): a node B's admin registered under a disco key it holds (the e2e test binary's `TestLabForgeCallMeMaybe`, in `inet`) sends lan1 sealed CallMeMaybes over a raw link relay connection holding B's server key; A's relay drops them, lan1 sends the named address nothing, and A's stats line shows `derp.LinkDisco`; with no disco across the link the pair still pings both ways, also after 130 s idle, on the relays. With relay-only off the pair goes `direct(...)`, and the same forgery makes lan1 ping the named address (the control) |

Each scenario starts with `lab_begin`, which removes every `ln-*` namespace
(and what runs in it) left by a crashed or `LAB_KEEP=1` run, so a scenario
run twice in a row passes. `LAB_KEEP=1 lab/run.sh natclass natclass` shows
the second run cleaning up after the first in the same container.

A new scenario is `lab/scenarios/<name>.sh` (bash, `set -euo pipefail`):

```bash
. "$LAB_DIR/lib/topo.sh"
lab_begin
topo_lan 2                      # lan1, lan2 on the internet bridge
topo_nat hard a b               # a behind gw-a, b behind gw-b (hard NAT)
ns_exec a ping -c1 "$INET_IP"
```

### Topology helpers (`lab/lib/topo.sh`)

| Function | Does |
|---|---|
| `topo_lan N` | nodes `lan1..lanN` directly on the internet bridge, addresses `203.0.113.(100+i)`, no NAT |
| `topo_nat <easy\|hard\|blocked> <node>...` | each node behind its own router `gw-<node>`: node `10.0.i.2/24`, router LAN `10.0.i.1`, router WAN `203.0.113.(10+i)`. Call once per kind to mix kinds |
| `ns_exec <name> <cmd>...` | run a command in namespace `<name>` (`inet`, a node, or `gw-<node>`) |
| `ns_bg <name> <log> <cmd>...` | start it in the background, output to `$LAB_LOGS/<log>`; prints the pid |
| `ns_etc <name>` | that namespace's `/etc/netns/` directory: a file there (e.g. `resolv.conf`) replaces `/etc/<file>` for commands run with `ns_exec`; `/etc/<file>` must exist, and `topo_reset` creates an empty `/etc/resolv.conf` when there is none |
| `node_ip <node>`, `gw_wan_ip <node>` | a node's address; the WAN address its NAT maps it to |
| `lab_wait <secs> <what> <cmd>...` | rerun a command (in this shell) every 0.1 s until it succeeds; on timeout run `$LAB_ON_TIMEOUT` (e.g. `lab_dump lan1`) and fail the scenario |
| `wait_for_log <log> <regex> [secs]` | wait for a line in a background command's log (a `lab_wait`) |
| `lab_stop <pid> <what>` | SIGTERM, then wait up to 5 s for the process to exit |
| `lab_begin`, `topo_reset`, `lab_fail <msg>` | clean slate (and teardown on exit); fail the scenario |

The internet namespace `inet` has `$INET_IP` (203.0.113.1) and `$INET_IP2`
(203.0.113.2) on bridge `br0`. Every namespace the lab makes is named
`ln-<name>`, and cleanup touches only those. NAT kinds: `easy` is
`MASQUERADE` (Linux keeps the source port: endpoint-independent mapping),
`hard` is `MASQUERADE --random-fully` (a new port per destination:
endpoint-dependent; about 1 run in 60,000 two random ports collide and
natclass reports EIM), `blocked` is easy plus a FORWARD drop of all UDP from
the node. Every router also drops unsolicited UDP to itself (INPUT, state
NEW), as a home router's firewall does: an accepted one would leave a
conntrack entry that clashes with the node's own later mapping to the same
peer, and MASQUERADE would move the node to another port, so no hole punch
could work.

`lab/lib/node.sh` (source it after `topo.sh`) runs the product in a
topology: `lab_server_init` (the server's state, `$SKEY`, and a reusable
auth key in `$AUTH` and the owner-only `$LAB_STATE/authkey`),
`lab_server_start <log>` (lochness-server in `inet` on `$INET_IP:8080`
with its relay and STUN responder; prints its pid), `lab_server` (both,
logging to `server.log`), `lab_daemon <node> [log]` (lochnessd in the
node's namespace; prints its pid), `lab_join <node> [authkey-file|-]`
(`lab_daemon` plus `lochness up`; fills `PID[<node>]` and `UP_OUT`),
`lab_nodes <node>...` (`lab_join` each; fills `IP4[<node>]`),
`cli <node> <args>`, `status_has`/`status_lacks <node> <regex>`,
`peer_path <node> <peer>` (the path column of the peer's status line),
`wait_path <node> <peer> <prefix> <since> <secs>`,
`ping_peer <from> <to> [tries] [addr]` and `lab_dump <node>...` (logs and
status).

Binaries are in `$LAB_BIN` (`lochnessd`, `lochness`, `lochness-server`,
`labnat`, `labstun`, `labdns`) and test binaries in `$LAB_TESTBIN`.

## Coverage of Linux-only files

`make cover` gates 100% statement coverage on macOS; Linux-only files
(`//go:build linux`, `_linux.go`) are measured here:

1. On the host, one test binary per package with tests:
   `go test -c -cover -coverpkg=./... -covermode=set -o bin/linux-$ARCH/test/<import path, / as ->.test <pkg>`
   (one package at a time, because `-o dir/` rejects the duplicate names
   `core.test`, `cli.test`; the mode comes from `make print-covermode`).
2. In the container each binary runs from its package's source directory
   (so `testdata` resolves) with `-test.gocoverdir=/out/covdata`, which is
   `bin/covdata-linux/` on the host (emptied first).
3. On the host, `go tool covdata textfmt -i=bin/covdata-linux -o bin/cover-linux.out`.
   `make cover` merges that profile with the macOS one while it matches the
   current sources (`bin/cover-linux.digest`, checked by
   `lab/lib/linux-profile.sh`); after any Go source edit it warns and skips
   the stale profile, so rerun `lab/run.sh cover`.

Before the real tree, the same steps run on `lab/testdata/covfixture`, a
two-package module whose package `a` has only a Linux-only file and no tests
and whose package `b`'s test calls it. `run.sh` fails unless
`bin/cover-linux-fixture.out` shows `a/a_linux.go` covered by `b`'s test.

A test binary built with `-coverpkg=./...` instruments only the packages it
links, so a Linux-only file must be reached by some test binary that runs in
the lab, or covercheck reports it missing.

### `LAB_COVER_SKIP`

Packages whose test binaries `lab/run.sh cover` neither builds nor runs,
listed with a reason in `lab/run.sh`:

| Package | Why |
|---|---|
| `internal/buildcheck/...` | its tests need the Go toolchain and module cache, which the image lacks: the license test runs `go list -deps -json`; the boundary, allowlist, license and covercheck tests read the real tree and the module cache |

Their coverage comes from the macOS profile alone. A Linux-only file in a
skipped package would be missing from both profiles and fail covercheck, so
skipped packages must stay free of Linux-only files. A package joins the list
only with a one-line reason next to it.

## What needs privilege

Only the container: `podman run --privileged` gives it `CAP_NET_ADMIN` and
`CAP_SYS_ADMIN` for `ip netns`, veth pairs, bridges, iptables and
`/dev/net/tun`. Nothing on the Mac runs as root, and no `sudo` is needed.
The container runs with `--network none`; the lab's networks exist only
inside it.

## On a Linux host without podman

Run the same scripts on the host as root, with iproute2, iptables, bash and
busybox-style `nc` installed (Go is needed only for the build and for
`cover`'s final merge):

```sh
make build-linux build-lab ARCH=amd64         # as your user; ARCH = this host's arch
sudo LAB_DIRECT=1 LAB_NO_BUILD=1 lab/run.sh smoke natclass
sudo env "PATH=$PATH" LAB_DIRECT=1 lab/run.sh cover   # root needs your Go (untested)
```

`ARCH` must be the host's architecture (`amd64` or `arm64`): the Makefile
defaults to `arm64`, while direct mode looks in `bin/linux-$ARCH/` with ARCH
taken from `uname -m` (`x86_64` is `amd64`), so on an amd64 host a plain
`make build-linux build-lab` leaves the binaries where `LAB_NO_BUILD=1` does
not look.

Direct-mode scenarios have been run only inside the lab container as root
(which has no podman), not on a real Linux host; direct-mode `cover` has not
been run at all.

Direct mode creates its namespaces in the host's network stack, all named
`ln-*`, and removes them when each scenario ends (and at the next scenario's
start after a crash). It touches no other namespace.

## Checking the real macOS tunnel (`lab/mac-check.sh`)

The lab above never touches the Mac's network. Four checks need the real darwin
`lochnessd` on a real `utun`, which needs root, so they run from one script:

```sh
lab/mac-check.sh static   # check 1: static peer file, ifconfig/netstat/route, ping both ways
lab/mac-check.sh join     # check 2: lochness-server + `lochness up`, status lists the peer, ping
lab/mac-check.sh derp-direct  # check 3 (plan 2): peer first on the DERP relay, then a direct path with a pong
lab/mac-check.sh roam         # check 4 (plan 2): a network change; the tunnel recovers
lab/mac-check.sh clean    # remove its containers (lochness-maccheck-*), temp dirs and the roam lo0 alias
```

Run it as yourself, **not** under sudo: it builds (`make build-darwin
build-linux`), asks for your sudo password once, and runs only the Mac daemon
under sudo, then stops it. The Linux peer is a separate podman container
(`lochness-maccheck-peer`, `--cap-add NET_ADMIN --device /dev/net/tun`) in the
running podman machine, which the script never starts or stops. Each step
prints PASS or FAIL; the exit code is 0 only if all pass, and containers, the
daemon and the temp dir (`/private/tmp/lochness-maccheck.*`) are removed at
the end (`MACCHECK_KEEP=1` keeps them).

- **static**: the peer's UDP port is published to `127.0.0.1:51820` (applehv's
  gvproxy forwards it, and the reply returns the same way). The Mac gets the
  peer's key through `--print-node-key` and dials `127.0.0.1:51820`. A static
  peer (no disco key) accepts WireGuard packets only from the endpoints its
  file lists (connmgr counts the rest as `NonCandidate`; there is no roaming),
  and gvproxy rewrites the source: the Mac's `127.0.0.1:51821` reaches the
  container as `192.168.127.1:<port gvproxy picks>`. So before the peer
  daemon starts, a busybox `nc -l -u -v` in the container logs where a probe
  from the Mac's UDP 51821 arrives, and that address becomes the peer's
  endpoint for the Mac; gvproxy keeps the mapping while traffic flows, so both
  daemons' packets use it (this relies on gvproxy's behaviour; a step FAILs if
  no probe arrives). Checks: the overlay address on a `utunN` (found by
  address), the per-peer `/32` route in `netstat -rn` and `route -n get`, Mac
  to peer ping, peer to Mac ping.
- **join**: one container runs `lochness-server` (TCP `MACCHECK_SRV_PORT`
  and UDP `MACCHECK_STUN_PORT` published to `127.0.0.1` on the same port
  numbers, default 8080 and 3478) and a `lochnessd` node; the Mac joins with
  the same reusable pre-auth key (read from stdin). The server listens on
  `0.0.0.0:$SRV_PORT` (default 8080) with `--derp-host 127.0.0.1` (serve
  refuses a wildcard `--listen` without `--derp-host`), so it advertises its
  relay and STUN responder as in derp-direct, at addresses both nodes can
  reach. The server hands each node the other's advertised endpoints:
  the peer's is its container address, which the Mac cannot reach, so the
  Mac's first ping may go through the relay or, before the relay path is up,
  fail; the script then has the peer ping the Mac (it dials the Mac's LAN
  address) and the Mac pings again. This check does not assert which path
  carries the pings; derp-direct does. A server on the Mac is not used: the
  container would need `host.containers.internal`, and the published-port
  server needs nothing.
- **derp-direct** (plan 2, phases 4-5): the join topology. The Mac reaches
  `127.0.0.1:8080` through the published port; the peer container is
  the server, so both nodes use one relay. DERP-first is forced from inside
  the peer container: before the Mac joins, `ip route add blackhole
  <addr>/32` for each of the Mac's IPv4 addresses, so the peer cannot send
  the Mac a direct UDP packet (the Mac cannot reach the container's private
  address anyway). Nothing on the Mac changes (no pf, no firewall rule), and
  the routes die with the container. Steps: overlay ping works and
  `lochness status` shows `derp(900)`, held for 5 s; the routes are deleted;
  within `MACCHECK_DIRECT_SECS` (60) the path becomes `direct(<addr>:port)`
  and the `pong=` column is set (not `pong=-`); the peer's own status is
  printed; the overlay ping still works. Expected status line, relay phase:
  `peer: peer 10.213.0.1/32,... nodekey:... pong=200ms derp(900) 10.88.0.33:42247`,
  direct phase: `... pong=200ms direct(192.168.1.137:49891) ...`. Direct
  needs macOS to accept the inbound UDP the peer sends through gvproxy; allow
  `lochnessd` if the firewall asks. A run in `MACCHECK_TUN=userspace` mode
  (no sudo, the peer pings the Mac) has passed this check.
- **roam** (plan 2, phase 6): a working tunnel (overlay ping and a pong),
  then a host network change, then the tunnel must recover. The link monitor
  watches the PF_ROUTE socket and compares every address of every up
  interface (loopback included) and the default interface, so the script
  adds an alias address (`MACCHECK_ALIAS_IP`, default 192.0.2.77, TEST-NET-1,
  never routed) to `lo0` with `sudo ifconfig lo0 alias`, and later removes
  it. Each change must make the daemon log `link change:` (it rebinds its UDP
  socket in place), and then the overlay ping must succeed again and
  `lochness status` must show a path and a pong, each within
  `MACCHECK_ROAM_SECS` (30); the recovery time is printed. This asks for
  sudo for `ifconfig` as well as for the daemon; the alias is removed at
  the end, on interrupt and by `clean`. It tests the rebind logic but not a
  real Wi-Fi switch: `MACCHECK_ROAM=manual` prints an `>>> ACTION NEEDED`
  prompt, you switch Wi-Fi network (or turn Wi-Fi off and on), and the script
  waits up to 4x `MACCHECK_ROAM_SECS` for the daemon to see it, then runs
  the same recovery checks. The podman machine's own networking may blip
  during a real switch; the script never touches the machine.
- The overlay stays off `100.64.0.0/10`: real Tailscale on the Mac routes
  all of it. `MACCHECK_POOL` (default `10.213.0.0/16`, an IPv4 CIDR written
  as its network address, `/8` to `/30`) is passed to `lochness-server init
  --ipv4-pool` in join, derp-direct and roam, and static takes its first two
  addresses (`10.213.0.1` for the Mac, `10.213.0.2` for the peer;
  `MACCHECK_MAC_IP` / `MACCHECK_PEER_IP` override them). A bad pool exits 2
  before anything starts. The script notes any other interface that holds an
  address inside the pool and warns when a lochness overlay address is also
  on another interface; join checks that both assigned addresses are in the
  pool, and `route -n get` must name the lochness `utunN`. Pick another pool
  if yours collides with a LAN or VPN.
- `MACCHECK_TUN=userspace` runs the Mac daemon without root on the netstack
  (no utun, route or Mac-side ping checks; the peer pings the Mac) to try the
  script, the container and the join flow without sudo. `static`, `join`
  and `derp-direct` pass this way; `roam` still needs sudo (alias mode) or
  you (manual mode).
- macOS's firewall may ask whether `lochnessd` may accept incoming
  connections; allow it for the peer-to-Mac direction.
