# Installing lochness

How to run `lochnessd` as a system service on Linux (systemd) and macOS
(launchd), serve the coordination server over HTTPS, and trust a private CA
on the nodes. The iOS app is installed from Xcode instead (`docs/ios.md`).

## Node: lochnessd as a service

`lochnessd` runs as root (it creates the TUN and installs addresses and
routes). Only installing the service needs `sudo`: day-to-day `lochness`
commands go through the local API socket, which is owned by group
`lochness` (mode 0660), so its members need no sudo.

1. Build and copy the binaries somewhere only root can write (the service
   runs the path you install from, symlinks resolved, as root; so
   `install-service` refuses a binary that it, or any directory above it,
   lets a user other than root replace, e.g. a Homebrew-owned
   `/usr/local/bin`):

   ```sh
   make build-darwin              # or build-linux: bin/<os>-<arch>/lochnessd, lochness, lochness-server
   sudo install -d -o root -m 0755 /usr/local/sbin   # macOS may not have it
   sudo install -m 0755 bin/darwin-arm64/lochnessd /usr/local/sbin/
   sudo install -m 0755 bin/darwin-arm64/lochness /usr/local/bin/
   ```

   On Linux, lochnessd runs the `ip`, `iptables` and `ip6tables`
   commands. Debian 13 ships without `iptables`; install it first
   (`apt install iptables`, the nftables-backed `iptables-nft`), or `lochness
   up` fails with `exec: "iptables": executable file not found in $PATH`.

2. Create group `lochness` and add yourself (once per machine):

   ```sh
   # macOS
   sudo dseditgroup -o create lochness
   sudo dseditgroup -o edit -a "$USER" -t user lochness
   # Linux
   sudo groupadd --system lochness
   sudo usermod -aG lochness "$USER"
   ```

   Log in again so the new membership applies. On Linux the group must be
   in `/etc/group` (the binaries are built with `CGO_ENABLED=0`, so
   NSS/LDAP groups are not seen).

3. Install and start the service:

   ```sh
   sudo /usr/local/sbin/lochnessd install-service
   ```

   This writes `/etc/systemd/system/lochnessd.service` (then
   `systemctl daemon-reload`, `systemctl enable lochnessd.service` and
   `systemctl restart lochnessd.service`) or
   `/Library/LaunchDaemons/com.github.ryanthedev.lochnessd.plist` (then
   `launchctl bootout` of an earlier copy and `launchctl bootstrap system ...`),
   so running it again after an upgrade replaces the running daemon. The
   service runs `lochnessd --socket-group lochness` plus any of `--state`,
   `--tun` and `--socket` you pass to `install-service`; a `--socket-group`
   you pass replaces `lochness` (`--socket-group ""` gives the root-only
   0600 socket). It starts at boot and is restarted when it exits. On macOS its output goes to
   `/var/log/lochnessd.log`; on Linux to the journal
   (`journalctl -u lochnessd`).

4. Join a tailnet, as a member of group `lochness` and without sudo:

   ```sh
   lochness up --server http://ctl.example:8080 --authkey-file ~/authkey --hostname mymac
   lochness status
   lochness down
   ```

5. To remove it:

   ```sh
   sudo /usr/local/sbin/lochnessd uninstall-service
   ```

   This stops the service (lochnessd removes the addresses and routes it
   installed when it stops), disables it and deletes the service file. The
   state directory (`/Library/lochness`, `/var/lib/lochness`) is kept, so a
   later install comes back as the same node.

### After a crash

lochnessd records every address and route it installs in
`<state>/os-state-osrouter.json` before it installs it. A clean stop
(SIGTERM, which is how systemd and launchd stop it) removes them
all and the file. After a crash (SIGKILL, a panic, a power cut) the next
start reads the file and removes what the crashed run left before it
installs anything, logging
`osrouter: a previous run left N routes and addresses: ...`. On Linux the
TUN device normally disappears with the process, taking its routes; the
file matters when the device outlives it (a persistent TUN, or a name still
in use). On macOS a `utun` always ends with its process, and its `utunN`
name may by then belong to another VPN (real Tailscale), so nothing is
deleted there: the entries are dropped.

## Server: HTTPS

`lochness-server serve` serves plain HTTP by default. The control channel
is still encrypted and authenticated (Noise IK, forward secret), but the
first contact's `/key` fetch is not: a node that trusts on first use takes
whatever key answers. With TLS the first fetch is verified too.

```sh
lochness-server serve --listen 192.0.2.10:443 \
  --tls-cert /etc/lochness/fullchain.pem --tls-key /etc/lochness/privkey.pem
```

- The certificate and key are PEM files (certbot's `fullchain.pem` and
  `privkey.pem` work as they are). They are loaded before anything is
  bound, and a bad pair stops `serve` with exit 1.
- They are reloaded when either file changes (size or modification time,
  looked at no more than once a second), so a renewal needs no restart. A
  changed pair that does not load (written half way, a certificate with the
  old key) is logged and the last good pair kept.
- The control API and the DERP relay share the TLS listener; the relay is
  then advertised to nodes as `https`. Only HTTP/1.1 is offered (the
  control and DERP upgrades take over the connection).
- There is no ACME in v1 (plan 3 Decision 1): get the certificate from
  certbot, a reverse proxy, or your own CA.

### The admin API over TLS

With `--tls-cert`, `--admin-listen` may also be a non-loopback IP literal
(`--admin-listen 192.0.2.10:9443`); that listener serves TLS with the same
certificate. A unix socket or a loopback address stays plain, and without
`--tls-cert` a non-loopback address is still refused before anything
binds. Admin commands reach it with
`--admin-url https://HOST:PORT --api-key-file KEY` and, for a private CA,
`--tls-ca CA.pem`; the certificate is verified for HOST before the API key
is sent, and redirects are never followed.

### Moving existing nodes to HTTPS

Keep the port. A node registered with `http://H:P` that is brought up with
`https://H:P` keeps its node ID, address and pinned key: it is the same
server (`lochness up --server https://H:P`, plus `--tls-ca` for a private
CA). If the server's key changed too, the node refuses it, warns with both
fingerprints and keeps retrying the pinned key. `https://H` (port 443) is
not the same server as `http://H:8080`: moving there needs `--server-key`
and a new registration.

## Nodes: a private CA

A node verifies an `https` server and its DERP relay against the system
roots, or against the CA certificates given with `--tls-ca`:

```sh
lochness up --server https://ctl.example --tls-ca ~/lochness-ca.pem --authkey-file ~/authkey
```

The file must hold only `CERTIFICATE` blocks (at most 32 KiB); anything
else is refused before the request is sent. The CA is stored with the
registration (`<state>/state.json`), so later `lochness up` runs and
daemon restarts use it without the flag; giving `--tls-ca` again replaces
it. A move to another server drops it. To go back to the system roots on
the same server (say, after the server moved to a public certificate),
run `lochness up --tls-ca system`: the stored CA is dropped and later runs
use the system roots (a CA file named `system` is `--tls-ca ./system`).
The iOS app passes the same PEM as `tls_ca` in its tunnel config, and
`"tls_ca": "system"` for the system roots.

## Manual checks (macOS)

1. `sudo lochnessd install-service`, then without sudo `lochness up ...`
   against a Linux lab node's server, `ping` that node, `lochness down`.
2. `sudo lochnessd uninstall-service`, then `netstat -rn | grep utun`
   shows no lochness route.

## Exit nodes

A Linux node offers itself with `lochness up --advertise-exit-node`; the
admin approves it like a route (`lochness-server routes approve <id>
0.0.0.0/0` approves both default routes). A policy grants it with the
destination `"internet"` (a literal `0.0.0.0/0` also opens the exit
node's own addresses and LAN, and `policy check` warns). A client uses it
with `lochness up --exit-node <name|ip>` (`--exit-node ""` stops); it needs
MagicDNS on the server. If the exit node goes away, internet traffic and
non-tailnet DNS stop (fail closed); they never fall back to the client's
own uplink. That holds from the daemon's start too: a node that comes up
again with an exit node chosen closes its default routes and DNS before
it reaches the server. A server move (`lochness up --server <other URL>
--server-key ...`) drops the chosen exit node, because it was a peer of
the old server; the daemon logs a warning and `lochness status` shows it
until an exit node is chosen again or `lochness down`.

LAN traffic, both OSes: without `--exit-node-allow-lan` everything,
including the host's own LAN (the prefixes of its interfaces that lie in
private, link-local or ULA space, bridges such as docker's included),
goes through the exit node; with it, the LAN stays local (traffic and
LAN resolvers alike). A LAN prefix that is also an accepted subnet route
goes through the tunnel. `lochness up --exit-node ""` and a server move
release the exit node's routes and DNS at once, and `lochness down`
releases them even before the node has reached the server.

How the client keeps lochness's own traffic off the tunnel:

- Linux: every tunnel route (the overlay, the MagicDNS address, accepted
  subnet routes, the exit node's default routes) lives in routing table
  5270, behind `ip rule not fwmark 0x2000000/0x2000000 table 5270
  priority 5270` (one per family); the main table gets no lochness
  route. lochnessd's control, DERP, peer UDP and DNS upstream sockets
  carry the mark, so they use the main table and the uplink, even when an
  accepted subnet route covers their destination. The mark is saved on
  connections and restored on replies (mangle CONNMARK rules) and
  `net.ipv4.conf.all.src_valid_mark` is set to 1, so a strict
  `rp_filter` keeps those replies. While an exit node is chosen the table
  also holds `unreachable default metric 4294967295` per family, so with
  the TUN gone (a crash) unmarked traffic is refused rather than sent out
  the uplink; with `--exit-node-allow-lan` the LAN prefixes are `throw`
  routes there (looked up in the main table). All of it is journaled;
  after a crash the next start removes it, unless the node comes up again
  with an exit node chosen, which keeps it (not the LAN throws, added
  again once the LAN is known) and installs it again before connecting,
  so a reboot is covered too. `ip route show table 5270`
  and `ip rule` show it.
- macOS: the default routes go in as their two halves (`0.0.0.0/1`,
  `128.0.0.0/1`, `::/1`, `8000::/1`), which leave the host's default
  route in place; without `--exit-node-allow-lan` the LAN prefixes go in
  as their halves too (longer than the LAN's own on-link route).
  lochnessd's sockets are bound to the default route's interface
  (`IP_BOUND_IF`/`IPV6_BOUND_IF`, from the link monitor; an IPv6-only
  uplink works). While the exit node's routes are in and no default
  interface is known, lochnessd refuses to open such a socket rather than
  let it follow the halves into the tunnel. Because the sockets are bound
  to the default interface, a control server, DERP server or peer that
  is reachable only through a split VPN's route on another interface
  (another VPN client's utun, say) is not reachable from lochnessd while
  it binds. DNS: a SystemConfiguration default resolver under
  `State:/Network/Service/6C6F6368-6E65-7373-8000-6578697464E5/DNS`
  points every name at the MagicDNS address, removed at down, at a clean
  stop and after a crash.

Known leaks, accepted for v1: with systemd-resolved, names under an
uplink link's own search domain (such as `lan`) still go to that link;
an exit node's LAN in public address space that is not advertised as a
route stays reachable under `"internet"`. The host's resolvers saved when
DNS capture starts are not re-read on a network change while it lasts.

### Manual checks (macOS, exit node on a Linux lab node)

These need root and a real network, so no automated test runs them.

1. `sudo lochnessd` (or the service), `lochness up --exit-node <node>`:
   `netstat -rn -f inet | grep -E '^(0|128)/1'` shows both halves on the
   utun, and `netstat -rn -f inet | grep ^default` still shows the
   Wi-Fi or Ethernet default route.
2. `scutil --dns | head -20` lists resolver #1 with the MagicDNS address
   and no domain (the default resolver); `dig example.com` answers.
3. `curl -s https://ifconfig.me` shows the exit node's public address;
   `lochness status` keeps listing peers, and `sudo lsof -nP -i -a -c
   lochnessd` shows the control and DERP connections leaving from the
   Wi-Fi address, not the overlay one.
4. Switch Wi-Fi networks: `lochness status` recovers within a few
   seconds and step 3 still holds.
5. `lochness down`: the halves and the `scutil --dns` entry are gone.
   Repeat 1, then `sudo kill -9` lochnessd and start it again: the halves
   and the default resolver are back before the node reaches the server
   (fail closed), and `curl` works again once it does. After `lochness
   down`, a kill and a start leave neither.
6. Stop the exit node: `curl` fails (no direct fallback) and
   `lochness status` warns once the exit node leaves the netmap.

## SSH

lochness can replace a host's own SSH server for its mesh peers, as
Tailscale SSH does. With it on, a peer runs plain `ssh alice@box` (or
`lochness ssh alice@box`) and the target's lochnessd answers on port 22
of its lochness addresses. There are no SSH keys or passwords: the caller
is known by its mesh identity (the WireGuard key its packets arrive
under), and the server's policy says which peers may log in as which
local users. lochnessd then starts the user's shell, `exec` command or
sftp as that user, the way sshd would.

What it does not do (v1): port, socket or tunnel forwarding (`-L`, `-R`,
`-D`, `-W`), agent forwarding (`-A`), X11 (`-X`, `-Y`), session
recording, SSH from linked networks, iOS or `--tun=userspace` targets,
Windows. Forwarding, agent and X11 requests are refused and audited.

Two switches must both be on before anyone gets in:

1. **On the target, root opts in.** SSH is off until root runs
   `lochness up --ssh` there, and root also names the local users it may
   log in as. Nothing the server sends can turn it on, add a user, allow
   root or allow sftp.
2. **The server's policy grants it.** An `ssh` section in the policy
   names who may log in where, as whom. Without a matching `ssh` rule a
   peer is refused, even when a network rule opens TCP 22 to it.

### Turning it on

On the target (Linux or macOS, lochnessd running as root on its real
TUN; the service from [Node: lochnessd as a service](#node-lochnessd-as-a-service)):

```sh
sudo lochness up --ssh --ssh-users alice --ssh-allow-sftp
```

| Flag | Does |
|---|---|
| `--ssh` | serve SSH on mesh port 22 (`--ssh=false` stops it) |
| `--ssh-users alice,bob` | the local users mesh SSH may log in as, whatever the policy grants (`""` for none) |
| `--ssh-allow-sftp` | let granted peers run sftp (and so plain `scp`; below) |
| `--ssh-allow-root` | let mesh SSH log in as root, when the policy also grants `root` |

All four need root (`sudo`): a member of the `lochness` group can still
run `lochness up`, but any SSH flag from them is refused. Each flag keeps
the value given before until set again, and the settings survive a
restart and a reboot (they live in `<state>/ssh.json`, root's alone, next
to the host key `<state>/ssh_host_ed25519_key`). `lochness status`
shows `ssh: on, users alice` and warns when something is off: no users,
no SSH server, a start that failed, a listener that keeps failing, or a
host sshd also on port 22 (below). A server move or a new server key
(`lochness up --server <other URL> --server-key ...`, by anyone allowed
to run `lochness up`) turns SSH off unless that same `up` is root's and
passes `--ssh`: the new server's policy is not the one you agreed to.
The status says so until SSH is on again.

Once on, **lochness owns port 22 of the node's lochness addresses**:
peers the policy does not grant are dropped there, and never reach a
host sshd. The SSH server lives inside the tunnel, not on an OS socket,
so a host sshd on `0.0.0.0:22` keeps working on the LAN and loopback.

### The policy

`policy set` takes an `ssh` list next to `rules`. Each rule has `src`
(who connects), `dst` (where they log in), `users` (the local user
names they may log in as), optional `sftp` and `comment`. `src` and `dst`
take only `node:ID`, `tag:NAME` and `group:NAME` (no `*`, `internet`,
addresses or `link:`, which `policy check` refuses, naming the field).
Users are plain names; there is no `*` or "same name as the caller".
For each (source, target) pair the first matching rule decides the users
and sftp.

Say your personal Mac is node 3 in `lochness-server nodes list`, and the
work machines are tagged `tag:work` (`nodes set-tags ID tag:work`, or a
pre-auth key made with `--tags tag:work`). This lets the Mac log in to
every `tag:work` machine as `alice` or `build`, with sftp:

```json
{
  "rules": [
    {"src": ["*"], "dst": ["*"]}
  ],
  "ssh": [
    {"src": ["node:3"], "dst": ["tag:work"], "users": ["alice", "build"],
     "sftp": true, "comment": "my Mac into the work machines"}
  ]
}
```

```sh
lochness-server policy check ssh-policy.json
lochness-server policy set ssh-policy.json
```

A tag works as the source as well (`"src": ["tag:personal"]`), and so
does a group of nodes and tags. The `ssh` rule is all a peer needs: it
makes the two nodes see each other, and the target admits the peer's
SYNs to port 22 by itself, so `rules` need not mention port 22 (and a
rule that opens TCP 22 grants no login). A login also needs the target to
allow the user locally (`--ssh-users`); `root` needs `--ssh-allow-root`
on the target too. Removing a rule, or the peer, closes its open
sessions on the target's next netmap (a second or two).

The target refuses a login when the user is unknown, not in
`--ssh-users`, or not one a person logs in as: a system account (uid
below 1000 on Linux, 500 on macOS, unless it is root and root is
allowed), a `nologin` or `false` shell or one missing from
`/etc/shells`, or a locked or expired account (Linux: the shadow entry;
macOS: only a disabled user, `DisabledUser`; password policies are not
read). Every refusal reads the same to the caller: `lochness: permission
denied`. The target also refuses new logins when its control stream has
shown no sign of life for 118 s, or, while that stream is down, a caller
whose node key has expired; sessions already open go on.

### Logging in: `lochness ssh` and `lochness ssh-config`

```sh
lochness ssh alice@box             # a shell
lochness ssh box -l alice -t top   # lochness's flags before the name, ssh's after
```

`lochness ssh [user@]NAME [ssh options and command]` finds the peer by its
name (or overlay address) and runs the system `ssh` (OpenSSH) at it,
told to trust only the host key pinned for that peer. The first time,
it pins the key the peer publishes through the server, in
`$XDG_CONFIG_HOME/lochness/known_hosts` (else
`~/.config/lochness/known_hosts`), under the alias
`lochness-node-<ID>`, and says so with the fingerprint. (ssh is told to
check that file alone, strictly; options lochness does not set still
come from your ssh_config, so a `KnownHostsCommand`, or
`VerifyHostKeyDNS yes`, that applies to all hosts can still vouch for a
key. Keep those in blocks for the hosts that need them; `ssh -G` shows
what applies.) A pin is never
rewritten: if the peer later stops publishing the pinned key, every
login fails, showing the pinned and the published fingerprints, until
you check the change and run (a key published beside the pinned one is
fine, and is not pinned):

```sh
lochness ssh --reset-host-key box
```

The next login pins the new key. The same file also remembers which
node each name and overlay address named when it was first used (as
`# lochness-name` and `# lochness-addr` comment lines, which ssh
ignores). If `box`, or one of the addresses of the node now called
`box`, named another node before (that node was removed and a new one
took its name, or its address was given out again), the login fails the
same way, showing the old node's pinned key and the new node's
published one, and `lochness ssh-config` leaves that peer out (it
reports it and exits 1). Check that the old node is really gone, then
`lochness ssh --reset-host-key box`: it forgets the name's and the
addresses' old nodes too. A node that only changed its name is still
itself; its new name is remembered beside the old.

Node IDs belong to a server: after moving to another server, an ID, a
name or an address may name a different machine than before, which
fails (safely); reset those names, or remove the file.

For plain `ssh`, `scp`, `sftp`, rsync and editors, `lochness ssh-config`
prints an ssh_config Host block per peer that serves SSH, with the same
pinning (it pins keys not pinned yet, and reports changed ones and exits
1):

```sh
lochness ssh-config > ~/.ssh/lochness.conf
# then, once, at the end of ~/.ssh/config:
#   Match all
#   Include lochness.conf
ssh alice@box
scp notes.txt alice@box:
```

Run it as yourself, not with `sudo`: the pins go to the running user's
known_hosts, and a root-owned file is one your own `ssh` cannot read.
Run it again when peers change. A peer gets a Host block only when its
name is one DNS label shared by no other peer (others are listed as
comments). ssh_config takes the first value it meets, so a generated
`Host box` shadows your own `Host box` alias if the Include comes first;
at the end of `~/.ssh/config` your own blocks win. Keep the `Match all`
line before it there: an `Include` after a `Host` line belongs to that
block and applies only to its host.

The same rule cuts the other way: a `Host *` (or `Match`) block earlier
in `~/.ssh/config` that sets `StrictHostKeyChecking`,
`UserKnownHostsFile`, `GlobalKnownHostsFile`, `KnownHostsCommand` or
`VerifyHostKeyDNS` wins over the generated block, and plain `ssh` to a
peer then no longer checks the pin (`StrictHostKeyChecking no` accepts
any key; another `UserKnownHostsFile` never reads the pins). The
generated file says so at its top. Check what applies to a peer with
`ssh -G box`: it must show `stricthostkeychecking true`, your lochness
`userknownhostsfile`, `globalknownhostsfile /dev/null`, no
`knownhostscommand` and `verifyhostkeydns false`. Move such settings
into blocks for the hosts that need them, or use `lochness ssh`, whose
options come first.

**scp needs sftp.** Modern `scp` runs over sftp, so it works only when
the rule has `"sftp": true` and the target runs `--ssh-allow-sftp`;
`scp -O` (the old protocol, over a plain `exec`) works without them.
sftp runs the system's `sftp-server` as the user.

### Moving from a host sshd

Turning lochness SSH on does not touch the host's own sshd; it keeps the
LAN. If peers used to reach the host's sshd over a mesh address (say
through Tailscale or an earlier lochness rule opening port 22), plain
`ssh` to that address now meets another host key and OpenSSH warns
`REMOTE HOST IDENTIFICATION HAS CHANGED`. That is expected once: remove
the old entry (`ssh-keygen -R <address or name>`) or use `lochness ssh` /
`lochness ssh-config`, which keep their own known_hosts. `lochness
status` on the target warns while a host sshd also listens on port 22.
To serve SSH only through lochness, turn the host's sshd off (macOS:
System Settings, General, Sharing, Remote Login).

Rollback:

- One node: `sudo lochness up --ssh=false` (open sessions end, and mesh
  port 22 goes to the OS again).
- The server, to a version without SSH: first `policy set` a policy
  without the `ssh` section, because an older server refuses the unknown
  key and then denies all traffic. Then stop it, run
  `sqlite3 lochness.db 'ALTER TABLE nodes DROP COLUMN ssh_host_keys; PRAGMA user_version=10'`
  in its state directory, and start the older binary.

### macOS limits

- **Privacy (TCC).** A session is started by lochnessd (root) through
  `login -f`, not from Terminal, so it has no app identity the user
  granted access to. `~/Desktop`, `~/Documents`, `~/Downloads` and
  other protected places (Photos, Mail data, removable volumes) may fail
  with `Operation not permitted`, with no consent prompt to answer, or
  hang: on one managed Mac, `ls ~/Documents` and `ls ~/Desktop` never
  returned from any non-GUI process, mesh SSH or not (another such Mac
  read them fine). Closing the connection ends the stuck command. Use
  other directories for files you move over mesh SSH.
- **Keychain.** The login keychain is usually locked unless the user is
  logged in at the screen, and even then a mesh session may not reach it, so
  `security`, `git` credential helpers and `gh auth` can fail.
- **Managed Macs.** EDR and MDM agents can see a root daemon
  (lochnessd) spawning `login` and shells and opening port 22 inside a
  tunnel. That is what it does; check your employer's acceptable-use
  rules before running a remote-shell daemon on their machine.
- **Accounts.** Expired accounts are seen only as disabled users
  (`DisabledUser`); password policies are not checked. At most 16 groups
  are set for a session.

### What a compromised coordination server can do

The server writes the policy, so whoever holds it (its machine or its
database) can grant a node of theirs SSH into any node **where root turned SSH on**, as **the users that node allows
locally** (`--ssh-users`), with sftp only where the node allows sftp,
and root only where it allows root. That is the price of logging in by
mesh identity: like Tailscale SSH, the server is trusted for who may log
in. An admin API key comes close when rules name tags: it can tag a node,
or mint a tagged pre-auth key, that a rule's `src` then matches; name
sources by `node:ID` where that matters.

What it cannot do:

- turn SSH on for a node, add a local user, allow root or sftp on it;
  those are root's choices on that node (`--ssh*`), checked again for
  every login;
- read session traffic (it is end to end between the two nodes);
- swap a pinned host key quietly: it could hand you a different machine
  under a peer's name or address, but `lochness ssh` and
  `lochness ssh-config` fail on a key that differs from the pin, and on a
  name or address that named another node before. A first login trusts
  what the server publishes (trust on first use).

Turn SSH on only on nodes where that trade is right, and keep
`--ssh-users` short.

A linked server (see [Linking networks](#linking-networks)) gets less
still: your server never grants a linked node SSH (`link:` is refused in
`ssh` rules), and a node refuses linked peers at mesh port 22 whatever
its netmap says.

### Limits

| Limit | Value |
|---|---|
| Key exchange and login | 10 s from the TCP accept |
| Connections at once | 32 in all, 4 from one peer (all its addresses) |
| New connections from one peer | 16 at once, then 1 a second |
| Sessions open at once on one connection | 10 |
| A logged-in connection with no session open | closed after 60 s |
| An open session | no idle timeout (as OpenSSH's default) |
| `LANG` and `LC_*` a session may set | 16, values up to 256 bytes (no `/`, no leading `-`); every other client variable is dropped |
| Refusal lines in the audit log | 30 a minute, over all peers; more are counted, not logged |
| Users per node (`--ssh-users`) and per policy rule | 32; a name 1 to 32 bytes of `A-Za-z0-9._-@`, not starting with `-`, `.` or `@`, not all digits (`@` is for macOS single sign-on accounts named by an email address: `lochness ssh Jo.Doe@example.com@NAME`) |
| `ssh` rules per policy | 256 |
| Host keys a node publishes | 4, 1 KiB each (lochnessd publishes one ed25519 key) |
| Control stream silence before new logins are refused | 118 s |

### Audit log

Every login and logout, session start (user, uid, pty, command) and
session end (exit status, bytes in and out, reason) is a line starting
`ssh:` in lochnessd's own log, with the peer's node ID and name, a short
node key and its source address; so is every refused connection, login
and request, up to 30 such lines a minute (more are counted, not
logged).
The same lines go to the system log:

- Linux: syslog, facility `auth`, tag `lochnessd`
  (`journalctl -t lochnessd`, or `/var/log/auth.log` / `/var/log/secure`).
- macOS: the unified log, through `/usr/bin/logger`; the entries carry
  no `lochnessd` tag there, so match the message:
  `log show --last 1h --predicate 'process == "logger" AND eventMessage BEGINSWITH "ssh: "'`.

A system log that cannot be written never blocks a session; lochnessd's
own log still has the line.

### Manual checks (macOS)

These need a real Mac as the target, root and the GUI, so no automated
test runs them. On the Mac, with Remote Login off: `sudo lochness up --ssh
--ssh-users <you> --ssh-allow-sftp`; a policy granting a second machine.

1. From the other machine, `lochness ssh <you>@<mac>`: a login shell
   whose `id` shows your uid and groups and whose `tty` is yours with
   mode 620 (`ls -l $(tty)`); the session did not print `lochness:
   login -f: ...; starting the session directly` (macOS's `login -f`
   ran).
2. `ls ~/Desktop ~/Documents` (TCC): note what fails; `security
   find-generic-password -s test` (Keychain): note what happens.
3. `scp` and `sftp` to the Mac; `scp -O` with sftp off.
4. On the Mac: `log show --last 10m --predicate 'process == "logger"' |
   grep 'lochnessd.*ssh:'` lists the login, start and end lines.
5. Remove the policy rule while a session is open: it ends within a few
   seconds; `lochness ssh` is then refused.
6. On the Mac, remove `/Library/lochness/ssh_host_ed25519_key` and
   restart lochnessd: `lochness ssh` fails showing both fingerprints
   until `lochness ssh --reset-host-key <mac>`.
7. `sudo lab/mac-check.sh intunnel` in a checkout on the Mac (the real
   utun's in-tunnel listener under load).

## Linking networks

Two lochness servers, each with its own admin and its own nodes, can link
their networks and share chosen nodes with each other. The devices need
no change: only the servers know about links. Each side keeps its own
policy and decides on its own what may reach its nodes; neither side has
to trust the other's server beyond the nodes that server chose to share.

What crosses a link, and what does not:

- **IPv6 only.** A linked node gets one address, inside the other
  server's random ULA /48. Both servers usually use the same IPv4 pool, so
  IPv4 never crosses.
- **No transit.** A node of yours reaches the linked network's shared
  nodes, never a third network through it, and the other side's nodes
  never use your relay to reach each other.
- **No exit nodes or subnet routes across a link.** A linked node is never
  an exit node or a subnet router for your nodes, and your subnet routers
  never forward a linked node's traffic.

### Linking, step by step

Alice runs server A, Bob server B. Each server needs a URL the other can
reach (the `serve --listen` address, or its HTTPS name).

1. Alice invites Bob. The code is single use, valid 1 h by default
   (`--expiry`, 24 h at most, on her server's clock):

   ```sh
   lochness-server link invite bob --url https://a.example:8443
   ```

   It prints the code (`lnk1-...`) and, separately, server A's key
   (`mkey:...`, also `lochness-server key`). Alice sends the code to Bob
   and the key by another channel (a call, a different messenger).
2. Bob accepts, naming the link on his side and giving his own URL. `-`
   reads the code from stdin (`@PATH` from a file), which keeps it out of
   the shell history and `ps`:

   ```sh
   lochness-server link accept - --name alice --url https://b.example:8443
   ```

   This dials the URL in the code, to the key in the code, and makes the
   link on both sides. If it says "invite already used", someone else used
   the code first: tell Alice.
3. **Fingerprint check, both sides.** A link stays pending, and carries
   nothing, until its admin confirms the other server's full key. Bob
   compares the key the accept printed with the one Alice sent and runs
   `link confirm alice mkey:<A's key>`; Alice gets B's key from Bob and
   runs `link confirm bob mkey:<B's key>`. If Alice's `link list` shows a
   pending `bob` with a key that is not Bob's, a stolen code was used:
   `link remove bob` and invite again. `--peer-key` at invite and
   `--confirm` at accept do the check in one step when the key is already
   known.

### Sharing: exports and rules

Two things decide what crosses, on each side:

- **Exports** (`link export bob tag:shared`): the nodes with one of the
  tags take part in the link. Taking part means being disclosed: the other
  side learns these nodes' names, keys, IPv6 addresses and endpoints,
  whether they offer something or only use the other side's nodes
  (WireGuard is mutual). A node that is not exported never sees a linked
  node and is never seen.
- **Rules** (`link allow bob --src SEL --dst SEL [--ports P] [--proto P]`):
  one side is exactly `link:bob`, the other `*`, `tag:NAME` or `node:ID`.
  `--src link:bob --dst tag:web --ports 443` lets Bob's shared nodes reach
  your exported `tag:web` nodes on 443; `--src tag:laptop --dst link:bob`
  lets your exported laptops see Bob's shared nodes (Bob's own rules decide
  which of his ports they reach). Without a rule nothing crosses.

A local node sees a linked node only when it is exported and a rule names
it. `*`, groups, tags and IP prefixes in the policy document never match a
linked node (`*` leaves every linked /48 out), and having no policy means
"everything among local nodes", not linked ones. `link:` is not accepted
in the policy document; link rules live with the link.

`link export`, `link allow` and `link list` warn when something will not
do what it looks like: a link that exports but has no rules, one with
rules that exports nothing, or a rule naming nodes that are not exported.
`policy check --state DIR` and `policy set --state DIR` warn about a
literal prefix in the policy that overlaps a linked /48 (that part is cut
out of it). `policy check` leaves the database as it is: a database of
another schema version (a newer binary next to a running server) is not
migrated, only reported, and the check itself still runs.

### Names

A linked node is `HOST.LINK` in `lochness status` (Bob's `nas`, linked as
`bob`, is `nas.bob`) and has a MagicDNS name under your suffix:
`nas.bob.lochness.internal`, with an AAAA record only. Local names always
win: an imported node whose full name is already a local node's is left
out, and every link's names live under the link's own label, so two links
can both have a `nas`.

The full name resolves, unless `HOST.LINK.<suffix>` is over 253 bytes
(a long host label, link name and suffix together): such a node gets no
record, and the link's "connected" log line counts it ("without a DNS
name"). The short form `nas.bob` depends on the system resolver: Alpine
(musl) tries the search domain first with `options ndots:2` in
`resolv.conf`, which lochnessd keeps when it manages the file; glibc with
its default `ndots:1` asks for `nas.bob` as it is first (one query leaves
for your upstream resolver) and then through the search domain, so it
resolves after that lookup. Use the full name where that leak matters.
A new link may not be named after a top-level domain: `link add-static`,
`link invite` and `link accept` refuse any two-letter name (every country
code is one) and the common generic and special-use ones (`com`, `dev`,
`local`, ...), since with a resolver that searches dotted names first,
`github.com` would then mean the linked node named `github`.

### Privacy: relay-only and LAN endpoints

By default the servers exchange each exported node's public endpoints
(`ip:port`), so pairs can find a direct path, and leave LAN addresses
(loopback, link-local, private, CGNAT) out.

- `link relay-only bob on` does three things on your side: your server
  sends your exported nodes to Bob's server without endpoints, gives your
  nodes Bob's without theirs, and your relay drops every disco message
  (path discovery: pings, pongs, call-me-maybe) crossing the link, either
  way. So no device is told, by a netmap or through the relays, an
  address on the other side, and unmodified devices never try a direct
  path: every packet goes through both relays, yours, then Bob's. The
  disclosure part holds against a hostile Bob too: a node of his that
  sends yours a relayed call-me-maybe (which would make your node ping
  the address it names and answer with its own endpoints, LAN ones
  included) never gets it through your relay (dropped and counted as
  `derp.LinkDisco`; `derp.LinkOutDisco` going out). Devices need no disco
  over the relays; `lochness status` shows `pong=-` for those peers (no
  relayed latency).
  - Relay-only controls what is disclosed, not what a device answers: a
    node of Bob's that already knows one of your node's addresses (sent
    before the switch, or learned some other way) can still ping it over
    UDP, and your node answers and may then take that direct path.
  - Either side turning it on keeps the pair on the relays, but it hides
    only the turning side's endpoints from the other server: with only
    Bob's on, your server still sends Bob's server your nodes' public
    endpoints (his devices just never get them). Each side that wants its
    addresses kept home turns it on.
  - Turn it on before exporting. Turned on later it cannot recall what
    was sent: Bob's server has stored your endpoints, and a pair already
    on a direct path keeps it while in use (each side learned the other's
    address from its packets).
  - What still crosses: the relays see who talks to whom and how much,
    and each server's own address is the URL the other dials.
- `link lan-endpoints bob on`: LAN addresses are sent and accepted over
  the link, for two networks on one LAN. The setting covers what the
  servers send; a device trying to reach a linked peer directly offers it
  all its own endpoints, LAN ones included (as Tailscale devices do).
  Relay-only stops that too: no device tries a direct path, and no
  call-me-maybe crosses.

### Relay between servers

Each device keeps one connection to its own server's relay. When a pair
has no direct path (for example both behind hard NAT, or relay-only), the
packets go from the device to its relay, over a relay connection between
the two servers, to the other relay and on to the other device. Each
relay checks every frame from the link: the sender must be one of that
link's shared nodes, the destination one of your exported nodes paired
with the link by a rule, and the link's budget must allow it.

### Unlinking and outages

`link remove bob` on either side removes the link there, tells the other
server, and both drop each other's nodes from every netmap within about
2 s. The other admin then removes the link on their side too (its redials
are refused). A linked server that cannot be reached keeps its nodes for
`serve --link-stale-ttl` (1 h by default, 1 s to 72 h), counted from its
last contact and kept across a restart; after that they are dropped.

### Limits

| Limit | Value |
|---|---|
| Links per server | 32 |
| Rules per link | 256 |
| Nodes imported per link | 256; `serve --link-max-imports` 1 to 1024 (a larger snapshot is refused whole) |
| Imported peers in one node's netmap | 256 over all links, leaving room for local peers on an iPhone; the rest are left out and logged |
| Endpoints per node | 16 |
| Link feed | 50 frames/s (burst 80), 1.5 MiB/s (burst 7.5 MiB), one snapshot a second (burst 5), frames up to 384 KiB; a peer over them is disconnected and redialed with backoff |
| Relay, per link and direction | 5000 packets/s and 20 Mbit/s into this server, each with a 2 s burst (no rate cap on what this server sends: only its queue bounds it, and the peer's budget what it accepts); queues of 1024 frames (1 MiB) per link out and 4096 frames (4 MiB) shared in; over that, frames are dropped and counted (`derp.Link*` in the stats line) |
| Connections | 4 per linked server (its feed and relay connections together: a connection cut without a close holds its slot until the 75 s idle timeout), 128 in all, 8 from servers no link names |
| Invite | single use, 1 h by default, 24 h at most |
| Peer URL | `http://` or `https://` host and port, 200 bytes; no loopback, private or link-local address unless `serve --link-allow-private` (and `link accept --allow-private-peer`), checked at every dial |

### What a linked server can and cannot do

A linked server is fully trusted for the nodes it exports, and for nothing
else. Whoever holds Bob's server key or database can do anything your
rules grant `link:bob`: add nodes to his export, change their keys, take
them offline. Your server makes sure that is the most it can get:

- It cannot reach your nodes that are not exported to it: it never learns
  them, they never get its nodes, and your relay drops frames to them.
- It cannot claim addresses outside its own /48, a key or name of yours or
  another link's, or a route (imports are checked one by one, and a
  duplicate key is refused).
- It cannot use your relay for its own nodes' traffic or to reach a third
  network, and its traffic through your relay is held to the link's
  budgets.
- It never sees your policy, tags, node IDs, admin API, pre-auth keys or
  logs, and it cannot change what your rules allow: each side enforces its
  own rules on traffic into its nodes.

What crosses the link about your exported nodes: their names, node and
disco keys (stable identifiers: two linked servers can tell the same node
apart), IPv6 addresses (revealing your /48), endpoints (unless your
side is relay-only, which also keeps the other side's devices from
getting them through disco; LAN ones only with `lan-endpoints`), and
online state. About
your server: its URL, public IP and /48, and how many nodes it exports.
When pairs go through the relays, each relay sees who talks to whom and
how much, as any relay does.
