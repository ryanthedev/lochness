package cli

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/cliflag"
)

// lochness ssh and lochness ssh-config (plan 8 phase 5): the system ssh,
// told to accept only the host key pinned for the peer (knownhosts.go).
// No SSH client is built in, and nothing passes through a shell: ssh's
// arguments are an argv.

const sshHelp = `Log in to a peer with the system ssh. Mesh SSH authenticates you by this node's identity (no keys
or passwords); the peer's lochnessd must serve it (sudo lochness up --ssh there) and the server's policy
must grant it. NAME is a peer's name or overlay address. lochness's flags go before NAME, ssh's own
options and the command after it: lochness ssh alice@box -t top.

The peer's SSH host key is pinned on first use, from the key it publishes, in
$XDG_CONFIG_HOME/lochness/known_hosts (else ~/.config/lochness/known_hosts), and ssh is told to accept
only it (a KnownHostsCommand, or VerifyHostKeyDNS yes, in your ssh_config still applies: keep those to
the hosts that need them). A key that changes later fails every login, showing both fingerprints, until --reset-host-key NAME. The
file also remembers which node each name and overlay address named: one that later names another node
fails the same way (showing the old node and the new) until --reset-host-key NAME.`

const sshConfigHelp = `Print an ssh_config(5) Host block for each peer that serves mesh SSH, so plain ssh, scp and sftp
use the same pinned host keys as lochness ssh (lochness ssh-config > ~/.ssh/lochness.conf, then at the
end of ~/.ssh/config a "Match all" line and "Include lochness.conf" after it, or ssh -F; an Include
after a Host line applies only to that host). Host keys not pinned yet are pinned now; a peer
whose key changed is reported (both fingerprints) and fails until lochness ssh --reset-host-key NAME. A
peer whose name or overlay address named another node before gets no block: it is reported, and
ssh-config exits 1, until lochness ssh --reset-host-key NAME. Hosts are the peers' names; a name that is
not one DNS label is skipped.`

// sshOptions are what lochness gives ssh before anything of the user's
// (ssh keeps the first value of an option): only the pinned key, never
// a key added by ssh itself, no password prompts.
func sshOptions(alias, knownHosts string) []string {
	return []string{
		"HostKeyAlias=" + alias,
		"StrictHostKeyChecking=yes",
		"UserKnownHostsFile=" + knownHosts,
		"GlobalKnownHostsFile=/dev/null",
		"UpdateHostKeys=no",
		"CheckHostIP=no",
		"PreferredAuthentications=none,publickey",
	}
}

func sshCommand(fs *flag.FlagSet) func(*runner) error {
	reset := fs.String("reset-host-key", "", "forget the SSH host key pinned for the peer `NAME` (name or overlay address), and which nodes its name and addresses named, so the next login pins the key it publishes now; alone, nothing else is done")
	return func(r *runner) error {
		if len(r.args) == 0 && *reset == "" {
			return cliflag.UsageError{Msg: "missing [user@]NAME"}
		}
		var user, target string
		if len(r.args) > 0 {
			user, target = splitUser(r.args[0])
			if user != "" || strings.Contains(r.args[0], "@") {
				if err := wire.CheckSSHUser(user); err != nil {
					return cliflag.UsageError{Msg: fmt.Sprintf("%s: %v", r.args[0], err)}
				}
			}
		}
		st, err := r.fetchStatus()
		if err != nil {
			return err
		}
		path, err := knownHostsPath(r.getenv)
		if err != nil {
			return err
		}
		kh, err := loadKnownHosts(path)
		if err != nil {
			return err
		}
		defer kh.close()
		if *reset != "" {
			if err := r.resetHostKey(kh, st, *reset); err != nil || target == "" {
				return err
			}
		}
		return r.ssh(kh, st, user, target, r.args[1:])
	}
}

// splitUser splits "user@name" at its last '@' (user "" without one).
func splitUser(arg string) (user, name string) {
	if i := strings.LastIndexByte(arg, '@'); i >= 0 {
		return arg[:i], arg[i+1:]
	}
	return "", arg
}

// resetHostKey forgets what the file holds about the peer name names:
// its pins, and its name's and addresses' bindings (to whichever node).
func (r *runner) resetHostKey(kh *knownHosts, st localapi.Status, name string) error {
	p, err := findPeer(st, name)
	if err != nil {
		return fmt.Errorf("--reset-host-key: %w", err)
	}
	pins, bindings := kh.forget(p)
	if err := kh.save(); err != nil {
		return err
	}
	switch {
	case pins > 0:
		cliflag.Say(r.stderr, "lochness ssh: forgot the SSH host key pinned for %s (node %d); the next login pins the key it publishes then\n", p.Name, p.ID)
	case bindings > 0:
		cliflag.Say(r.stderr, "lochness ssh: forgot the nodes the name and addresses of %s (node %d) were bound to; the next login pins the key it publishes then\n", p.Name, p.ID)
	default:
		cliflag.Say(r.stderr, "lochness ssh: no SSH host key was pinned for %s (node %d)\n", p.Name, p.ID)
	}
	return nil
}

// ssh checks the target peer's host key against its pin (pinning it on
// first use) and replaces this process with the system ssh, logged in to
// the peer's overlay address as user ("" ssh's default) with args after
// it.
func (r *runner) ssh(kh *knownHosts, st localapi.Status, user, target string, args []string) error {
	p, err := findPeer(st, target)
	if err != nil {
		return err
	}
	addr, ok := sshAddr(p)
	if !ok {
		return fmt.Errorf("%s (node %d) has no overlay address", p.Name, p.ID)
	}
	newly, err := kh.checkPin(p)
	if err != nil {
		return err
	}
	khArg, err := sshConfigPath(kh.path)
	if err != nil {
		return err
	}
	bin, err := r.lookPath("ssh")
	if err != nil {
		return fmt.Errorf("no ssh client (OpenSSH's ssh) on this host: %w", err)
	}
	if err := kh.save(); err != nil {
		return err
	}
	kh.close() // not held through the session (exec closes it too: the descriptor is close-on-exec)
	if newly {
		cliflag.Say(r.stderr, "lochness ssh: pinned the SSH host key of %s (node %d): %s\n", p.Name, p.ID, fingerprint(p.SSHHostKeys[0]))
	}
	if !p.Online {
		cliflag.Say(r.stderr, "lochness ssh: %s (node %d) is offline; trying anyway\n", p.Name, p.ID)
	}
	argv := []string{"ssh"}
	for _, o := range sshOptions(pinAlias(p.ID), khArg) {
		argv = append(argv, "-o", o)
	}
	if user != "" {
		argv = append(argv, "-l", user)
	}
	argv = append(append(argv, addr.String()), args...)
	if err := r.exec(bin, argv, r.environ()); err != nil {
		return fmt.Errorf("running %s: %w", bin, err)
	}
	return nil
}

// findPeer is the one peer target names: by its name (a trailing dot
// allowed) or one of its overlay addresses. None, several, or a node of
// a linked network (which mesh SSH never serves) is an error.
func findPeer(st localapi.Status, target string) (localapi.PeerStatus, error) {
	ip, ipErr := netip.ParseAddr(target)
	name := strings.TrimSuffix(target, ".")
	var found []localapi.PeerStatus
	for _, p := range st.Peers {
		if ipErr == nil && slices.ContainsFunc(p.Addresses, func(a netip.Prefix) bool { return a.Addr() == ip.Unmap() }) ||
			ipErr != nil && name != "" && p.Name == name {
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 0:
		return localapi.PeerStatus{}, fmt.Errorf("no peer named %q (lochness status lists the peers; this node is %s)", target, cmp.Or(st.BackendState, "?"))
	case len(found) > 1:
		var ids []string
		for _, p := range found {
			ids = append(ids, fmt.Sprintf("node %d at %s", p.ID, prefixes(p.Addresses)))
		}
		return localapi.PeerStatus{}, fmt.Errorf("%q names %d peers (%s): give one's overlay address", target, len(found), strings.Join(ids, ", "))
	case found[0].ID >= importedIDBase:
		return localapi.PeerStatus{}, fmt.Errorf("%s is a node of a linked network: mesh SSH serves only this network's nodes", found[0].Name)
	}
	return found[0], nil
}

// sshAddr is the address ssh connects to: the peer's first IPv4
// overlay address, else its first address.
func sshAddr(p localapi.PeerStatus) (netip.Addr, bool) {
	for _, a := range p.Addresses {
		if a.Addr().Is4() {
			return a.Addr(), true
		}
	}
	if len(p.Addresses) > 0 {
		return p.Addresses[0].Addr(), true
	}
	return netip.Addr{}, false
}

// errHostKeysChanged fails ssh-config after its output when some peer's
// pinned key is no longer published, or its name or an address was
// another node's.
var errHostKeysChanged = errors.New("some peers' SSH host keys or nodes changed (above): their logins fail until lochness ssh --reset-host-key NAME")

// sshConfigWarning heads ssh-config's output: ssh_config takes the
// first value it meets, so the user's own earlier blocks override the
// pins (checked with ssh -G).
const sshConfigWarning = `# Warning: ssh takes the first value it meets. A "Host *" (or Match) block earlier in your ssh config
# that sets StrictHostKeyChecking, UserKnownHostsFile, GlobalKnownHostsFile, KnownHostsCommand or
# VerifyHostKeyDNS overrides the pinning below for these hosts. Check with: ssh -G NAME
`

// sshConfig prints a Host block per peer serving mesh SSH, pinning the
// keys not pinned yet (saved before the output) and reporting changed
// ones on stderr.
func (r *runner) sshConfig() error {
	st, err := r.fetchStatus()
	if err != nil {
		return err
	}
	path, err := knownHostsPath(r.getenv)
	if err != nil {
		return err
	}
	khArg, err := sshConfigPath(path)
	if err != nil {
		return err
	}
	kh, err := loadKnownHosts(path)
	if err != nil {
		return err
	}
	defer kh.close()
	peers := slices.Clone(st.Peers)
	slices.SortFunc(peers, func(a, b localapi.PeerStatus) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	var b strings.Builder
	fmt.Fprintf(&b, "# lochness ssh-config: the mesh SSH peers of %q; host keys pinned in %s\n", st.ServerURL, path) // quoted: a comment holds no line break
	b.WriteString(sshConfigWarning)
	changed, names := false, map[string]int{}
	for _, p := range st.Peers {
		names[p.Name]++
	}
	for _, p := range peers {
		addr, hasAddr := sshAddr(p)
		var newly bool
		var skip string
		var err error
		switch {
		case !hostLabel(p.Name):
			skip = "its name is not one DNS label"
		case names[p.Name] > 1:
			skip = "another peer has the same name"
		case p.ID >= importedIDBase:
			skip = "a node of a linked network"
		case !hasAddr:
			skip = "no overlay address"
		case len(p.SSHHostKeys) == 0:
			skip = "serves no mesh SSH"
		default:
			newly, err = kh.checkPin(p)
		}
		var hk *hostKeyChangedError
		var rb *peerReboundError
		switch {
		case skip != "":
			fmt.Fprintf(&b, "# skipped node %d %q: %s\n", p.ID, p.Name, skip)
			continue
		case errors.As(err, &rb):
			// No block: it would pin the new node under the old name.
			changed = true
			cliflag.Say(r.stderr, "lochness ssh-config: %v\n", err)
			fmt.Fprintf(&b, "# skipped node %d %q: its name or an address was another node's (lochness ssh --reset-host-key %s)\n", p.ID, p.Name, p.Name)
			continue
		case errors.As(err, &hk):
			changed = true
			cliflag.Say(r.stderr, "lochness ssh-config: %v\n", err)
		case err != nil:
			fmt.Fprintf(&b, "# skipped node %d %q: an invalid SSH host key\n", p.ID, p.Name)
			continue
		case newly:
			cliflag.Say(r.stderr, "lochness ssh-config: pinned the SSH host key of %s (node %d): %s\n", p.Name, p.ID, fingerprint(p.SSHHostKeys[0]))
		}
		fmt.Fprintf(&b, "\nHost %s\n\tHostName %s\n", p.Name, addr)
		for _, o := range sshOptions(pinAlias(p.ID), khArg) {
			k, v, _ := strings.Cut(o, "=")
			fmt.Fprintf(&b, "\t%s %s\n", k, v)
		}
	}
	if err := kh.save(); err != nil {
		return err
	}
	kh.close() // before printing: a stalled stdout must not hold every other lochness ssh at the lock
	if _, err := fmt.Fprint(r.stdout, b.String()); err != nil {
		return fmt.Errorf("printing the configuration: %w", err)
	}
	if changed {
		return errHostKeysChanged
	}
	return nil
}

// hostLabel reports whether name is one DNS label, [a-z0-9-] not
// starting or ending with '-', 1 to 63 bytes (what the server names a
// node): safe as an ssh_config Host, which matches patterns ('*', '?',
// '!', ',') and would take another host's traffic for a name with a dot.
func hostLabel(name string) bool {
	if name == "" || len(name) > wire.MaxDNSLabelLen || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	return !strings.ContainsFunc(name, func(c rune) bool { return (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' })
}
