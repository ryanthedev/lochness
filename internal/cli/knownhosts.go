package cli

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/ryanthedev/lochness/internal/kernel/localapi"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// The lochness known_hosts file (plan 8 phase 5): the SSH host keys
// lochness ssh and lochness ssh-config pinned, one line per key,
// "lochness-node-<ID> TYPE BASE64", where the alias is what ssh is told
// as HostKeyAlias (a peer's address or name may change; its node ID
// does not). A pin is made on first use from the key the peer publishes
// in the netmap and never rewritten: a key the peer no longer publishes
// fails every connection until lochness ssh --reset-host-key removes it.
// Lines the user added are kept as they are.
//
// The file also binds the names and overlay addresses lochness ssh and
// ssh-config met to the node they named then (final review, threats.md
// T10), in comment lines ssh ignores:
//
//	# lochness-name "NAME" ID
//	# lochness-addr ADDRESS ID
//
// NAME only when it is one DNS label (hostLabel; quoted besides), and
// ADDRESS in netip's canonical form; lines that do not parse so are no
// bindings (and are kept). A name or address that now belongs to another
// node fails like a changed key (peerReboundError) until --reset-host-key,
// which forgets the bindings too.

// knownHostsName is the file, in the lochness config directory.
const knownHostsName = "known_hosts"

// maxKnownHosts bounds the file read (4 keys of 1 KiB for each of
// wire.MaxPeers peers fit many times over).
const maxKnownHosts = 16 << 20

// importedIDBase is where the IDs of nodes imported from linked networks
// start (the server's policy.ImportedIDBase, which a client cannot
// import): mesh SSH never serves them (plan 8: linked networks
// excluded).
const importedIDBase = 1 << 62

// pinAlias is the known_hosts name of the peer with node ID id.
func pinAlias(id uint64) string { return "lochness-node-" + strconv.FormatUint(id, 10) }

// The binding lines' prefixes (comments to ssh).
const (
	bindName = "# lochness-name "
	bindAddr = "# lochness-addr "
)

// binding is one binding line: kind (bindName or bindAddr), what it
// binds (a name, unquoted, or an address) and the node ID.
type binding struct {
	kind, key string
	id        uint64
}

// parseBinding reads a binding line; ok is false for any other line,
// one whose name is not one DNS label or whose address is not canonical
// included.
func parseBinding(l string) (b binding, ok bool) {
	for _, kind := range []string{bindName, bindAddr} {
		rest, found := strings.CutPrefix(l, kind)
		i := strings.LastIndexByte(rest, ' ')
		if !found || i < 0 {
			continue
		}
		id, err := strconv.ParseUint(rest[i+1:], 10, 64)
		key := rest[:i]
		if kind == bindName {
			key, err = unquoteLabel(key, err)
		} else if a, aerr := netip.ParseAddr(key); aerr != nil || a.String() != key {
			err = errors.New("not a canonical address")
		}
		return binding{kind: kind, key: key, id: id}, err == nil
	}
	return binding{}, false
}

// unquoteLabel is the quoted DNS label q (prior a parse error to keep).
func unquoteLabel(q string, prior error) (string, error) {
	name, err := strconv.Unquote(q)
	if err == nil && !hostLabel(name) {
		err = errors.New("not one DNS label")
	}
	return name, cmp.Or(prior, err)
}

// line is the binding's line.
func (b binding) line() string {
	key := b.key
	if b.kind == bindName {
		key = strconv.Quote(key)
	}
	return b.kind + key + " " + strconv.FormatUint(b.id, 10)
}

// peerBindings are what p's name (when one DNS label) and addresses
// would be bound as.
func peerBindings(p localapi.PeerStatus) []binding {
	var out []binding
	if hostLabel(p.Name) {
		out = append(out, binding{kind: bindName, key: p.Name, id: p.ID})
	}
	for _, a := range p.Addresses {
		out = append(out, binding{kind: bindAddr, key: a.Addr().String(), id: p.ID})
	}
	return out
}

// knownHostsPath is $XDG_CONFIG_HOME/lochness/known_hosts, else
// $HOME/.config/lochness/known_hosts (an XDG_CONFIG_HOME that is not
// absolute is ignored, as the XDG spec says).
func knownHostsPath(getenv func(string) string) (string, error) {
	if x := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(x) {
		return filepath.Join(x, "lochness", knownHostsName), nil
	}
	if h := getenv("HOME"); filepath.IsAbs(h) {
		return filepath.Join(h, ".config", "lochness", knownHostsName), nil
	}
	return "", errors.New("no place for the lochness known_hosts file: set HOME (or XDG_CONFIG_HOME) to an absolute path")
}

// knownHosts is the file's lines, as read and as changed since, and the
// lock held on its directory until close.
type knownHosts struct {
	path    string
	lines   []string
	changed bool
	lock    *os.File
}

// lockDir takes an exclusive lock on the open directory d, waiting for
// it (a lock on the directory, not on a file in it: atomicfs.Replace
// renames the file, and a read-only directory still reads). Tests
// replace it.
var lockDir = func(d *os.File) error { return syscall.Flock(int(d.Fd()), syscall.LOCK_EX) }

// loadKnownHosts makes the file's directory (0700) if missing, locks it
// (lockDir: another lochness ssh or ssh-config waits until close, so
// neither loses the other's pins) and reads the file at path (none yet:
// empty). It must be a regular file of mode 0600 or stricter, not a
// link, of at most maxKnownHosts bytes (atomicfs.ReadMax: no more is
// read). The caller closes it.
func loadKnownHosts(path string) (*knownHosts, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("the lochness config directory: %w", err)
	}
	d, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("the lochness config directory: %w", err)
	}
	if err := lockDir(d); err != nil {
		d.Close() // drop: opened read-only, for the lock only
		return nil, fmt.Errorf("locking the lochness config directory %s: %w", dir, err)
	}
	k := &knownHosts{path: path, lock: d}
	data, err := atomicfs.ReadMax(path, 0o600, maxKnownHosts)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return k, nil
	case err != nil:
		k.close()
		return nil, fmt.Errorf("the lochness known_hosts file: %w", err)
	}
	if text := strings.TrimSuffix(string(data), "\n"); text != "" {
		k.lines = strings.Split(text, "\n")
	}
	return k, nil
}

// close releases the lock (closing the directory releases it). Closing
// twice does nothing.
func (k *knownHosts) close() {
	if k.lock != nil {
		k.lock.Close() // drop: opened read-only, for the lock only
		k.lock = nil
	}
}

// pins are the keys ("TYPE BASE64") pinned for alias: the lines whose
// first field is exactly alias.
func (k *knownHosts) pins(alias string) []string {
	var out []string
	for _, l := range k.lines {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == alias {
			out = append(out, f[1]+" "+f[2])
		}
	}
	return out
}

// pin adds a line for each key under alias.
func (k *knownHosts) pin(alias string, keys []string) {
	for _, key := range keys {
		k.lines = append(k.lines, alias+" "+key)
	}
	k.changed = true
}

// bound is the node ID the binding of kind and key names (the first
// line's), ok false when there is none.
func (k *knownHosts) bound(kind, key string) (uint64, bool) {
	for _, l := range k.lines {
		if b, ok := parseBinding(l); ok && b.kind == kind && b.key == key {
			return b.id, true
		}
	}
	return 0, false
}

// bind adds the bindings not there yet.
func (k *knownHosts) bind(bs []binding) {
	for _, b := range bs {
		if _, ok := k.bound(b.kind, b.key); !ok {
			k.lines = append(k.lines, b.line())
			k.changed = true
		}
	}
}

// unbind removes the binding lines drop selects and reports how many.
func (k *knownHosts) unbind(drop func(binding) bool) int {
	n := len(k.lines)
	k.lines = slices.DeleteFunc(k.lines, func(l string) bool {
		b, ok := parseBinding(l)
		return ok && drop(b)
	})
	removed := n - len(k.lines)
	k.changed = k.changed || removed > 0
	return removed
}

// forget removes what the file holds about p: the pins of its node ID,
// the bindings of its name and addresses (to whichever node) and every
// binding to its node ID. It reports the pins and bindings removed.
func (k *knownHosts) forget(p localapi.PeerStatus) (pins, bindings int) {
	mine := peerBindings(p)
	bindings = k.unbind(func(b binding) bool {
		return b.id == p.ID || slices.ContainsFunc(mine, func(m binding) bool { return m.kind == b.kind && m.key == b.key })
	})
	return k.unpin(pinAlias(p.ID)), bindings
}

// unpin removes alias's lines and reports how many there were.
func (k *knownHosts) unpin(alias string) int {
	n := len(k.lines)
	k.lines = slices.DeleteFunc(k.lines, func(l string) bool {
		f := strings.Fields(l)
		return len(f) > 0 && f[0] == alias
	})
	if removed := n - len(k.lines); removed > 0 {
		k.changed = true
		return removed
	}
	return 0
}

// save writes the file when it changed: atomically, mode 0600 (its
// directory exists: loadKnownHosts made it).
func (k *knownHosts) save() error {
	if !k.changed {
		return nil
	}
	data := ""
	for _, l := range k.lines {
		data += l + "\n"
	}
	if err := atomicfs.Replace(k.path, []byte(data), 0o600); err != nil {
		return fmt.Errorf("writing the lochness known_hosts file: %w", err)
	}
	k.changed = false
	return nil
}

// errHostKeyChanged is matched by checkPin's error when a peer no longer
// publishes a key pinned for it.
var errHostKeyChanged = errors.New("SSH host key changed")

// hostKeyChangedError is checkPin's refusal: both fingerprints and what
// to do.
type hostKeyChangedError struct {
	peer              string // the peer's name and node ID
	reset             string // what --reset-host-key takes
	pinned, published []string
}

func (e *hostKeyChangedError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "the SSH host key of %s has changed: refused.\n", e.peer)
	for _, k := range e.pinned {
		fmt.Fprintf(&b, "  pinned:    %s\n", fingerprint(k))
	}
	for _, k := range e.published {
		fmt.Fprintf(&b, "  published: %s\n", fingerprint(k))
	}
	fmt.Fprintf(&b, "If the node's host key was replaced (its lochnessd state was reset or it was reinstalled), run:\n"+
		"  lochness ssh --reset-host-key %s\n"+
		"Otherwise something may be impersonating it (a compromised coordination server can publish any key): do not connect.", e.reset)
	return b.String()
}

func (e *hostKeyChangedError) Unwrap() error { return errHostKeyChanged }

// errPeerRebound is matched by checkPin's error when p's name or one of
// its addresses was bound to another node.
var errPeerRebound = errors.New("SSH peer name or address names another node")

// peerReboundError is checkPin's refusal of a peer whose name or address
// was another node's: what changed, the old nodes' pins and the new
// node's keys, and what to do.
type peerReboundError struct {
	peer      string   // the peer's name and node ID
	reset     string   // what --reset-host-key takes
	was       []string // "the name NAME was node ID", "address ADDR was node ID"
	pinned    []string // the old nodes' pins, "node ID: TYPE SHA256:..."
	published []string
}

func (e *peerReboundError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s is not the node its name or address named before: refused.\n", e.peer)
	for _, w := range e.was {
		fmt.Fprintf(&b, "  %s\n", w)
	}
	for _, k := range e.pinned {
		fmt.Fprintf(&b, "  pinned:    %s\n", k)
	}
	for _, k := range e.published {
		fmt.Fprintf(&b, "  published: %s\n", fingerprint(k))
	}
	fmt.Fprintf(&b, "If that node was replaced (removed and added again, or this node moved to another server), run:\n"+
		"  lochness ssh --reset-host-key %s\n"+
		"Otherwise something may be impersonating it (a compromised coordination server can give a name or an address to any node): do not connect.", e.reset)
	return b.String()
}

func (e *peerReboundError) Unwrap() error { return errPeerRebound }

// rebound is p's refusal when its name or an address is bound to
// another node, else nil.
func (k *knownHosts) rebound(p localapi.PeerStatus) error {
	e := &peerReboundError{peer: fmt.Sprintf("%s (node %d)", p.Name, p.ID), reset: p.Name, published: p.SSHHostKeys}
	var olds []uint64
	for _, b := range peerBindings(p) {
		id, ok := k.bound(b.kind, b.key)
		if !ok || id == p.ID {
			continue
		}
		what := "address " + b.key
		if b.kind == bindName {
			what = "the name " + b.key
		}
		e.was = append(e.was, fmt.Sprintf("%s was node %d", what, id))
		if !slices.Contains(olds, id) {
			olds = append(olds, id)
			for _, key := range k.pins(pinAlias(id)) {
				e.pinned = append(e.pinned, fmt.Sprintf("node %d: %s", id, fingerprint(key)))
			}
		}
	}
	if len(e.was) == 0 {
		return nil
	}
	return e
}

// checkPin decides p against the file: its name or an address bound to
// another node is a *peerReboundError; then its published host keys
// against its pins: none yet pins them all (newly true); every pinned
// key still published is fine (keys published besides them are not
// pinned: a pin is never rewritten); a pinned key no longer published is
// a *hostKeyChangedError. On either refusal nothing is changed;
// otherwise p's name and addresses are bound to it (those not bound
// yet). Keys are checked (wire.CheckSSHHostKeys) before any of that,
// since they reach the file; a peer publishing none serves no mesh SSH.
func (k *knownHosts) checkPin(p localapi.PeerStatus) (newly bool, err error) {
	who := fmt.Sprintf("%s (node %d)", p.Name, p.ID)
	switch err := wire.CheckSSHHostKeys(p.SSHHostKeys); {
	case err != nil:
		return false, fmt.Errorf("%s publishes an invalid SSH host key: %w", who, err)
	case len(p.SSHHostKeys) == 0:
		return false, fmt.Errorf("%s publishes no SSH host key: it serves no mesh SSH (on it: sudo lochness up --ssh --ssh-users NAME)", who)
	}
	if err := k.rebound(p); err != nil {
		return false, err
	}
	alias := pinAlias(p.ID)
	pinned := k.pins(alias)
	for _, key := range pinned {
		if !slices.Contains(p.SSHHostKeys, key) {
			return false, &hostKeyChangedError{peer: who, reset: p.Name, pinned: pinned, published: p.SSHHostKeys}
		}
	}
	k.bind(peerBindings(p))
	if len(pinned) == 0 {
		k.pin(alias, p.SSHHostKeys)
		return true, nil
	}
	return false, nil
}

// fingerprint is key's type and OpenSSH SHA256 fingerprint (the SHA-256
// of the key blob, unpadded base64), as ssh-keygen -l shows it.
func fingerprint(key string) string {
	typ, b64, _ := strings.Cut(key, " ")
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return typ + " (an unreadable key)"
	}
	sum := sha256.Sum256(blob)
	return typ + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// sshConfigPath quotes path for ssh's configuration (a config file or an
// -o option): in double quotes, '%' doubled (ssh expands %-tokens in
// known_hosts paths). A path with a double quote or a control character
// cannot be written that way, and one with '$' would have ssh expand
// ${VAR} in it (no escape exists): both are refused.
func sshConfigPath(path string) (string, error) {
	if strings.ContainsFunc(path, func(r rune) bool { return r == '"' || r == '$' || r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("the lochness known_hosts path %q holds a double quote, a '$' or a control character, which ssh's configuration cannot carry: set XDG_CONFIG_HOME to another directory", path)
	}
	return `"` + strings.ReplaceAll(path, "%", "%%") + `"`, nil
}
