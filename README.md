# lochness

lochness is a self-hosted WireGuard mesh for Linux, macOS, and iOS. It runs a
coordination server (`lochness-server`), a node daemon (`lochnessd`), a CLI
(`lochness`), and an iOS app. It speaks its own control protocol and does not
work with Tailscale clients or servers.

Features:

- Direct UDP mesh with STUN/disco NAT traversal and an embedded DERP relay
- MagicDNS, subnet routes, and Linux exit nodes (plus an on-demand exit spawner)
- JSON ACLs, node key expiry, and ephemeral pre-auth keys
- Mesh SSH with identity auth (no `authorized_keys` to manage)
- Server-to-server linking to share chosen nodes across separate tailnets

Licensed under MIT (see `LICENSE` and `NOTICE`).

## Quickstart (5 minutes)

This puts two Linux machines on one LAN into a mesh. Machine A runs the
server and a node; machine B runs a node. Swap `192.168.1.10` for A's LAN
address. Only one `lochnessd` runs per host, so you need two machines. If
A runs a firewall, open TCP 8080 and UDP 3478 on it.

1. **Build and install** on both machines (or build once and copy `bin/`).
   On ARM machines use `ARCH=arm64` and `bin/linux-arm64`:

```sh
make build-linux ARCH=amd64
sudo install -m 0755 bin/linux-amd64/lochnessd /usr/local/sbin/
sudo install -m 0755 bin/linux-amd64/lochness bin/linux-amd64/lochness-server /usr/local/bin/
```

2. **Start the server** on A, and leave it running:

```sh
lochness-server init --state ~/lochness-server
lochness-server serve --state ~/lochness-server --listen 192.168.1.10:8080
```

3. **Mint a pre-auth key** on A, in a second terminal. It is shown once:

```sh
lochness-server preauthkey create --state ~/lochness-server --reusable
```

4. **Join each machine** with its own hostname. On A:

```sh
sudo lochnessd install-service
printf '%s\n' '<preauth-key>' | sudo lochness up --server http://192.168.1.10:8080 --authkey - --hostname a
```

   On B, the same with `--hostname b`:

```sh
sudo lochnessd install-service
printf '%s\n' '<preauth-key>' | sudo lochness up --server http://192.168.1.10:8080 --authkey - --hostname b
```

5. **Check the mesh** from A:

```sh
sudo lochness status
sudo lochness ping b
```

`ping` should end on a `direct` pong. Plain HTTP is fine for a LAN trial;
for anything else, use TLS as below.

## Deploying on a server

Run the server on a VPS with TCP 443 and UDP 3478 open, and a TLS
certificate from certbot or your own CA:

```sh
sudo lochness-server init --state /var/lib/lochness-server
sudo lochness-server serve --state /var/lib/lochness-server \
  --listen :443 --derp-host vpn.example.com \
  --tls-cert /etc/letsencrypt/live/vpn.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/vpn.example.com/privkey.pem
sudo lochness-server preauthkey create --state /var/lib/lochness-server --reusable
```

Then join each node with `--server https://vpn.example.com`. On Linux,
install `iptables` first if you want exit nodes; Debian 13 does not ship it.
[`docs/install.md`](docs/install.md) covers the rest: running without sudo,
the firewall, exit nodes, mesh SSH, and linking networks.

## Docs

- [`docs/install.md`](docs/install.md): installing servers and nodes, TLS, exit nodes, mesh SSH, linking networks.
- [`docs/ios.md`](docs/ios.md): building and installing the iPhone app.
- [`docs/errors-and-logging.md`](docs/errors-and-logging.md): the error-handling and logging rules every package follows.
- [`docs/flaky.md`](docs/flaky.md): the ledger of flaky and hanging tests, and the rules for adding to it.
- [`internal/node/nebridge/MEMORY.md`](internal/node/nebridge/MEMORY.md): the iOS tunnel extension's memory budget and measurements.
- [`internal/node/nebridge/SIZE.md`](internal/node/nebridge/SIZE.md): the iOS framework's archive size, per phase.
- [`internal/node/adapters/connmgr/BENCH.md`](internal/node/adapters/connmgr/BENCH.md): node data path benchmarks.
- [`internal/server/BENCH.md`](internal/server/BENCH.md): server benchmarks.
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability.

## Layout

Each deployable has a pure **core** (domain, use cases, ports) and
**adapters** around it; `cmd/*` wires them together.

| Path | Role |
|---|---|
| `cmd/lochness-server`, `cmd/lochnessd`, `cmd/lochness` | composition roots |
| `internal/kernel/**` | pure code shared by both cores (key types, protocol messages) |
| `internal/server/core`, `internal/node/core` | the cores; no I/O, no wall clock |
| `internal/server/adapters/*`, `internal/node/adapters/*` | adapters, one per technology |
| `internal/platform/**` | technical helpers for adapters (atomic files, key files, ...) |
| `internal/buildcheck` | tests enforcing the import rules, the third-party allowlist and licenses; `covercheck` |

Every package's `doc.go` states its role and what it may import. The rules
are enforced by `internal/buildcheck`; a new folder needs a row there.

## Building

Requires Go (the `go` line in `go.mod` selects the toolchain; with
`GOTOOLCHAIN=auto` it is downloaded on first use). All builds are pure Go
(`CGO_ENABLED=0`).

| Target | Does |
|---|---|
| `make test` | (cached; `TEST_TIMEOUT`, default 10m, per test binary) unit tests plus boundary, allowlist and license checks, then the Noise interop tests (`internal/platform/noise/interop`, a separate module) |
| `make cover` | fails unless every package has 100% statement coverage (merges the lab's Linux profile when it is current) |
| `make gate` | the uncached full tier: every test once (`-count=1`) under coverage plus the interop tests; replaces `go test -count=1 ./... && make cover` |
| `make fuzz-noise [FUZZTIME=30s]` | the Noise fuzz targets, FUZZTIME each |
| `make build-linux [ARCH=amd64]` | binaries into `bin/linux-$(ARCH)/` (default arm64) |
| `make build-darwin` | binaries into `bin/darwin-arm64/` |
| `make build-lab [ARCH=amd64]` | the lab-only tools `labnat`, `labstun` into `bin/linux-$(ARCH)/` |
| `make lab [SCENARIO=smoke]` | the Linux netns lab in the running podman machine (default: every scenario); see `lab/README.md` |
| `make lab-cover` | Linux coverage run in the lab (`bin/cover-linux.out`, merged by `make cover`) |
| `make lab-selftest` | host-only checks of `lab/run.sh` and `lab/lib/cover.sh` (no podman) |
| `make print-covermode` | prints the coverage mode shared by `make cover` and the lab |

## Running

Three binaries; each has `--help`, and exits 0 when done, 1 on an error and
2 on a usage error.

### `lochness-server`, the coordination server

Every command takes `--state DIR` (default `/Library/lochness-server` on
macOS, `/var/lib/lochness-server` elsewhere), which holds `lochness.db` and
`server.key`.

| Command | Does |
|---|---|
| `init [--ipv4-pool 100.64.0.0/10]` | create the state directory: database and server key (refuses an initialized one) |
| `key` | print the server's public key (`mkey:...`), to pin with `lochness up --server-key` |
| `preauthkey create [--reusable] [--ephemeral] [--expiry 24h] [--tags tag:a,...]` | create a pre-auth key and print it (shown only once) |
| `preauthkey list` | list pre-auth keys (IDs only; secrets are not stored) |
| `nodes list` | list registered nodes |
| `nodes delete ID` | delete a node; its machine needs a pre-auth key to register again |
| `nodes expire ID` | expire a node's key now: it drops out of every netmap until it re-authenticates (`lochness up --force-reauth`) |
| `nodes set-expiry ID WHEN` | set when a node's key expires: a duration from now (`720h`), an RFC 3339 time, or `never` |
| `nodes set-tags ID TAGS` | set a node's ACL tags (`tag:web,tag:db`; `""` for none) |
| `policy get` / `policy set FILE` / `policy check FILE` | print, set or only check the ACL policy (below); a refused policy leaves the old one in force; `check` needs no state directory |
| `link invite NAME --url URL [--expiry 1h] [--peer-key mkey:...]` | print a one-time code (`lnk1-...`) that links another lochness server as NAME (below); `link invite list` / `link invite revoke ID` |
| `link accept CODE --name NAME --url URL [--confirm mkey:...]` | accept another server's code: dials it, to the key in the code, and makes the link on both sides; CODE `-` reads it from stdin, `@PATH` from a file |
| `link confirm NAME mkey:...` | confirm a pending link: the peer's full key, as its admin sent it to you |
| `link add-static NAME --peer-key mkey:... --url URL --prefix P/48` | link without an invite (run on both sides; an admin and test path: active at once) |
| `link export NAME TAGS` / `link allow NAME --src S --dst D [--ports] [--proto]` | share the nodes with one of TAGS over link NAME / add a rule for traffic across it (`--ports`/`--proto` on inbound rules, `--src link:NAME`, only) |
| `link list` / `link remove NAME` | list this server's key, /48 and links (state, peer key, last contact, nodes imported and exported) / remove a link (both sides drop each other's nodes) |
| `link relay-only NAME on\|off` / `link lan-endpoints NAME on\|off` | send and accept no endpoints over the link and let no disco cross the relays, so pairs meet only through the relays / send and accept LAN endpoints over it (both off by default) |
| `apikey create` / `apikey list` / `apikey revoke ID` | admin API keys (shown only once; stored hashed) |
| `serve [--listen :8080] [--derp-host HOST] [--per-ip-rate 10] [--max-conns 1000] [--stun-port 3478] [--key-expiry 4320h] [--ephemeral-grace 5m] [--admin-listen ADDR]` | run the control API, the embedded DERP relay (at `/derp` on the same port), the STUN responder and the admin API until SIGINT or SIGTERM |

**ACL policy.** Without a policy every node may reach every other. Once
one is set, everything it does not allow is denied, and a node sees only
the peers a rule lets it talk to (either way). The policy is JSON:

```json
{
  "groups": {"group:dev": ["node:3", "tag:laptop"]},
  "rules": [
    {"src": ["group:dev"], "dst": ["tag:web"], "ports": ["22", "8000-8099"],
     "proto": ["tcp"], "comment": "developers to the web servers"}
  ]
}
```

`src` and `dst` take `*`, `group:NAME`, `tag:NAME`, `node:ID` (the ID in
`nodes list`) and IP addresses or prefixes; node names are not selectors,
since a node picks its own. An IP selector follows the address: once a
node is deleted, the next node given its address matches it. Ports apply to TCP, UDP and SCTP; without
`proto` a rule with ports allows TCP and UDP, one without allows every
protocol. Tags come from the pre-auth key a node registered with
(`--tags`) or from `nodes set-tags`. Unknown fields are refused; use the
`comment` field for notes. `policy set` warns (and still sets it) when a
policy allows no traffic at all, and shows the one-line allow-all policy
to set instead: `{"rules": [{"src": ["*"], "dst": ["*"]}]}`. The server compiles the policy into each
node's netmap and nodes enforce it in their packet filter.

**SSH.** An optional `ssh` list in the policy grants mesh SSH logins:
`{"src": ["node:3"], "dst": ["tag:work"], "users": ["alice"], "sftp": true}`
lets node 3 log in to the `tag:work` nodes as `alice`, with sftp. `src`
and `dst` take only `node:ID`, `tag:NAME` and `group:NAME`; users are
plain local names. A grant takes effect only on nodes whose root turned
SSH on and allows that user (`lochness up --ssh`, below); a network rule
opening TCP 22 grants no SSH. Setup, the client side, limits and what a
compromised server could do are in
[`docs/install.md`](docs/install.md#ssh).

**Key expiry.** A node key expires `--key-expiry` (default 180 days, `0` =
never) after it was registered or rotated, on the server's clock. An
expired node drops out of every netmap, its control stream and relay
connection are closed, and `lochness status` says "node key expired"; it
comes back with `lochness up --force-reauth` and a pre-auth key, keeping
its node ID and IP under a new node key. An ephemeral node (`preauthkey
create --ephemeral`) is deleted once it has been offline for
`--ephemeral-grace`.

**Admin API.** `serve` also serves an HTTP admin API (`/api/v1/nodes`,
`/api/v1/preauthkeys`, bearer API keys) on `--admin-listen`: by default the
unix socket `<state>/admin.sock` (mode 0600), or a loopback `IP:PORT`;
`off` turns it off. Any other address is refused before anything binds,
since the admin API is local-only (no TLS). While `serve` runs, the `nodes` and
`preauthkey` commands can go through it instead of opening the database:
`--admin-url unix:/var/lib/lochness-server/admin.sock --api-key-file PATH`
(the key file must be `chmod 600`).

**Linking two networks.** Two lochness servers can share chosen nodes
with each other, and the devices need no change. Alice runs
`link invite bob --url HER_URL`, Bob `link accept - --name alice --url HIS_URL`
(the code on stdin), and each confirms the other server's full key with
`link confirm` before anything crosses. Each side shares the nodes it
`link export`s, and lets traffic across only as its own `link allow`
rules say; `*` and IP selectors in the policy never match a linked network.
A linked node is `HOST.NAME`, with the MagicDNS name `HOST.NAME.<suffix>`
(AAAA only: links are IPv6 only). Pairs that cannot go direct meet through
both servers' relays; `link relay-only NAME on`, set before exporting,
keeps pairs on the relays: no endpoints are sent or given out, and no
disco crosses the relays, so the other side's devices are never told
this side's addresses, even modified ones (each side turns it on to keep
its own addresses from the other server; a peer that already knows an
address can still try it directly). `link remove` on either side
drops the other's nodes on both within about 2 s. No transit, exit nodes
or subnet routes cross a link. The walkthrough, limits and threat summary
are in [`docs/install.md`](docs/install.md#linking-networks).

`--ipv4-pool` is the overlay IPv4 range node addresses come from: an IPv4
CIDR written as its network address (`10.77.0.0/24`, not `10.77.0.1/24`),
from `/8` to `/30` (a `/30` holds two nodes). The default is
`100.64.0.0/10`, the range Tailscale also uses, so pick another one on a
machine that runs Tailscale too. The pool is stored in the database at init
and `serve` always uses the stored one; since init refuses an initialized
state directory, changing it means a new state directory. A database with
no stored pool gets `100.64.0.0/10` on first use.

`serve` needs two ports open in a firewall: the `--listen` TCP port (control
API and DERP relay) and the `--stun-port` UDP port (default 3478, the IANA
STUN port; `0` picks a free one). Nodes learn both from their netmap. The
relay is advertised as region `--derp-region-id` (default 900) at the
`--listen` host, or at `--derp-host` when given. A `--listen` with no
specific host (the default `:8080`, `0.0.0.0`, `::`) gives nodes nothing to
dial, so `serve` then refuses to start (exit 2) unless `--derp-host` names
the host or IP nodes reach the server at; it never guesses one. For
example `serve --listen :8080 --derp-host vpn.example.com`. The relay is
always on: there is no flag to run without it. `--help` lists the other
flags (`--derp-port`, `--max-streams`).

### `lochnessd`, the node daemon

| Flag | Does |
|---|---|
| `--state DIR` | the node's keys and state (default `/Library/lochness` on macOS, `/var/lib/lochness` elsewhere) |
| `--tun NAME` | TUN device (default `utun` on macOS, `lochness0` elsewhere), or `userspace` for the rootless netstack |
| `--static-peers FILE` | bring the tunnel up from a static peer file instead of a server (lab/dev) |
| `--print-node-key` | print the node's WireGuard public key and exit |
| `--socket PATH` | the local API socket (default `/var/run/lochnessd.sock`) |
| `--socket-group GROUP` | the group whose members may use the local API without sudo (default `lochness`) |
| `--map-poll-interval 15s` | how often a running node re-fetches its netmap |

A real TUN needs root (or `CAP_NET_ADMIN` on Linux). One lochnessd runs per
host: a daemon with a real TUN holds `/var/run/lochnessd.lock` and every
daemon holds `<state>/lochnessd.lock`; a second one is refused, naming the
running one's pid. (`--host-lock` and `LOCHNESSD_HOST_LOCK` move the host
lock for the lab and tests only; a lock file another user could write,
link or own is refused.) The local API socket
is mode 0660 and owned by `--socket-group`; each connection's peer
credentials are checked too, and only root, lochnessd's own user and the
group's members get in (others get "permission denied"). If the group does
not exist, lochnessd warns at startup and the socket is 0600 (root and
lochnessd's own user only);
`--socket-group ""` asks for that without the warning. To let a user run
`lochness` without sudo:

```sh
# macOS
sudo dseditgroup -o create lochness
sudo dseditgroup -o edit -a "$USER" -t user lochness
# Linux
sudo groupadd --system lochness
sudo usermod -aG lochness "$USER"
```

then restart lochnessd and log in again (new group memberships apply to new
sessions). On Linux the binaries are built with `CGO_ENABLED=0`, so the group
must be in `/etc/group` (NSS/LDAP groups are not seen).

How a node reaches its peers: every pair starts on the server's DERP relay
(TCP), and each node learns its public address from the STUN responder.
Nodes exchange disco pings with each peer's endpoints and, through the
relay, CallMeMaybe messages listing their own endpoints, so both sides ping
at once and both NATs open; a pong moves the pair to the direct UDP path.
While traffic flows the direct path is pinged every 2 s (every 5 s when
idle); when its pongs stop for 6.5 s (12 s idle) the pair falls back to the
relay and keeps probing, and the lost path is taken again after two pongs in
a row. Another direct path replaces the current one only when it is more
than 10% faster. A NAT that maps every
destination to a new port (endpoint-dependent, "hard") or blocks UDP keeps
the pair on the relay. lochnessd also watches the host's network (Linux
netlink, macOS route socket, and a 30 s poll): when an address or the
default route changes it rebinds its UDP socket on the same port, redials
the relay and reopens the control stream if their local address is gone,
and re-runs STUN, so the node keeps working after a network move without a
restart. Without a link monitor (it failed to start, logged as a warning)
only connection timeouts notice a move.

### `lochness`, the CLI

`lochness [--socket PATH] <command>`: `up`, `down`, `status [--json]`,
`ip [-4|-6]`, `ping`, `ssh`, `ssh-config`.

`lochness status` lists each peer as `peer: NAME ADDRESSES NODEKEY
pong=AGE rtt=RTT PATH ENDPOINT`: `pong=2.4s` is the age of the last disco
pong (`pong=-` before any), `rtt=1.2ms` its round trip (to the tenth of a
millisecond; `rtt=-` when unknown), and `PATH` is `direct(ADDR:PORT)`,
`derp(REGION)` or `none`. `--json` has the same with `last_pong` as a
timestamp and `latency_ms` as milliseconds.

`lochness ping [--count N] [--timeout DUR] [--until-direct] NAME` sends
disco pings to a peer (by name, MagicDNS name or overlay address), one a
second, and prints each pong as it comes, with the path it took and its
round trip, then min/avg/max. A peer without a direct path is pinged
through DERP while each ping also probes its UDP candidates (and sends it a
CallMeMaybe), so a later ping can go direct. Defaults: 5 pings, 5 s per
pong, and `--until-direct`: stop at the first direct pong, and fail when
none came direct (`--until-direct=false` sends every ping).

`lochness up [--server URL] [--server-key mkey:...] [--hostname NAME] [--force-reauth]`
connects the node. On first contact the server's key is pinned (trust on
first use) unless `--server-key` pins it explicitly. A new node needs a
pre-auth key:

| Option | Reads the key from |
|---|---|
| `--authkey-file PATH` | a file only its owner can access (`chmod 600`; a file with any group or world permission bit is refused). A symlink is judged by its target |
| `--authkey -` | one line of stdin, e.g. `lochness-server preauthkey create \| lochness up --authkey -` on one machine, or a pipe from a secret store |
| `--authkey KEY` | the command line; works, but prints a warning, since the key is visible in `ps` and in your shell history |

The key is never printed or logged.

Mesh SSH (Linux and macOS, lochnessd as root on an OS TUN; details in
[`docs/install.md`](docs/install.md#ssh)):

| Command or flag | Does |
|---|---|
| `sudo lochness up --ssh --ssh-users alice[,bob]` | serve SSH on this node's mesh port 22 to the peers the policy's `ssh` section grants, as these local users only (`--ssh=false` stops it); root only, kept across restarts |
| `sudo lochness up --ssh-allow-sftp` / `--ssh-allow-root` | also allow sftp (and so `scp`) / logins as root, where the policy grants them; root only |
| `lochness ssh [user@]NAME [ssh args]` | run the system `ssh` at a peer, trusting only its host key, pinned on first use in `~/.config/lochness/known_hosts`; a changed key fails, showing both fingerprints |
| `lochness ssh --reset-host-key NAME` | forget a peer's pinned host key (after checking why it changed) |
| `lochness ssh-config` | print ssh_config Host blocks for the peers that serve SSH, with the same pins, for plain `ssh`, `scp` and `sftp`; run it without `sudo` |

`--hostname NAME` sets the node's name on the server. Without it the node
keeps the name it is registered under (also with `--force-reauth`); a new
node, or one moved to another server, takes the daemon host's name.

`--force-reauth` (with a pre-auth key) registers the node again under a
fresh node key, e.g. after its key expired. With the same server the node
keeps its ID and IP. A changed `--server` still needs `--server-key`, and
then the node registers with the new server afresh. The new key is staged
in `node.next` in the state directory until the server grants it, so a
crash during the rotation is resolved at the next start by asking the
server which key it holds.
