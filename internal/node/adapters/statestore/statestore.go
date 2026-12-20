package statestore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/node/core"
	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// File names inside the state directory.
const (
	FileName = "state.json"
	LockName = "state.lock"
	SSHName  = "ssh.json" // the SSH settings (plan 8), root's alone (0600)
)

// The file system calls; tests replace them.
var (
	readFile = atomicfs.Read
	replace  = atomicfs.Replace
	readDir  = os.ReadDir
	remove   = os.Remove
	openLock = func(path string) (*os.File, error) { return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) }
	// readSSHFile reads ssh.json: root's alone, checked on the descriptor
	// it reads (atomicfs.ReadPrivate), at most 1 MiB.
	readSSHFile = func(dir, name string) ([]byte, error) { return atomicfs.ReadPrivate(dir, name, 1<<20) }
	// flock takes the lock without waiting. (Flock exists on the v1
	// platforms, macOS and Linux; a Windows port needs LockFileEx.)
	flock = func(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
)

// Store keeps the node core's State in dir/state.json and its SSH
// settings in dir/ssh.json. It implements core.StateStore and
// core.SSHStore.
type Store struct {
	path    string
	sshPath string
	lock    *os.File
}

var (
	_ core.StateStore = (*Store)(nil)
	_ core.SSHStore   = (*Store)(nil)
)

// sshFile is ssh.json's form, version 1.
type sshFile struct {
	V         int      `json:"v"`
	Enabled   bool     `json:"enabled,omitempty"`
	Users     []string `json:"users,omitempty"`
	AllowRoot bool     `json:"allow_root,omitempty"`
	AllowSFTP bool     `json:"allow_sftp,omitempty"`
}

// file is the on-disk form, version 1.
type file struct {
	V           int                `json:"v"`
	ServerURL   string             `json:"server_url,omitempty"`
	ServerKey   keys.MachinePublic `json:"server_key,omitzero"`
	NodeID      uint64             `json:"node_id,omitempty"`
	Addresses   []netip.Prefix     `json:"addresses,omitempty"`
	Hostname    string             `json:"hostname,omitempty"`
	WantRunning bool               `json:"want_running,omitempty"`
	TLSCA       []byte             `json:"tls_ca,omitempty"` // PEM, base64 in JSON (plan 3 phase 2; absent before)
	// Subnet route choices (plan 3 phase 6; absent before: none, off, SNAT on).
	AdvertiseRoutes []netip.Prefix `json:"advertise_routes,omitempty"`
	AcceptRoutes    bool           `json:"accept_routes,omitempty"`
	NoSNAT          bool           `json:"no_snat,omitempty"`
	// Exit node choices (plan 3 phase 7; absent before: none).
	AdvertiseExitNode bool       `json:"advertise_exit_node,omitempty"`
	ExitNode          string     `json:"exit_node,omitempty"`
	ExitNodeAllowLAN  bool       `json:"exit_node_allow_lan,omitempty"`
	ExitDNSAddr       netip.Addr `json:"exit_dns_addr,omitzero"`
	ExitDNSSuffix     string     `json:"exit_dns_suffix,omitempty"`
}

// Open opens the store in the existing directory dir and locks it, so no
// second daemon uses the same state. Holding the lock, it removes temp
// files a crashed Save left behind (atomicfs.Replace temps of state.json
// and ssh.json, which no one else can be writing now).
func Open(dir string) (*Store, error) {
	lock, err := openLock(filepath.Join(dir, LockName))
	if err != nil {
		return nil, fmt.Errorf("statestore: %w", err)
	}
	if err := flock(lock); err != nil {
		lock.Close() // drop: the flock error is the one returned; nothing was written to the lock file
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("statestore: state directory %s is in use by another lochnessd", dir)
		}
		return nil, fmt.Errorf("statestore: locking %s: %w", dir, err)
	}
	// Best effort: a temp left behind is never read, and the next Open
	// retries.
	entries, _ := readDir(dir) // drop: best effort, see above: the next Open retries
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "."+FileName+".tmp-") || strings.HasPrefix(e.Name(), "."+SSHName+".tmp-") {
			remove(filepath.Join(dir, e.Name())) // drop: best effort, see above: the next Open retries
		}
	}
	return &Store{path: filepath.Join(dir, FileName), sshPath: filepath.Join(dir, SSHName), lock: lock}, nil
}

// Close releases the lock.
func (s *Store) Close() error { return s.lock.Close() }

// Load returns the stored State, or the zero State when there is no file
// yet. A file that is corrupt, of another version, not a regular file or
// readable by others is an error (never a silent reset, since the file
// holds the pinned server key) and is left untouched.
func (s *Store) Load(ctx context.Context) (core.State, error) {
	if err := ctx.Err(); err != nil {
		return core.State{}, err
	}
	data, err := readFile(s.path, 0o600)
	if errors.Is(err, fs.ErrNotExist) {
		return core.State{}, nil
	}
	if err != nil {
		return core.State{}, fmt.Errorf("statestore: %w", err)
	}
	var f file
	if err := strictjson.Decode(data, &f); errors.Is(err, strictjson.ErrTrailing) {
		return core.State{}, fmt.Errorf("statestore: %s is corrupt: data after the state", s.path)
	} else if err != nil {
		return core.State{}, fmt.Errorf("statestore: %s is corrupt: %w", s.path, err)
	}
	if f.V != 1 {
		return core.State{}, fmt.Errorf("statestore: %s has version %d, want 1", s.path, f.V)
	}
	return core.State{ServerURL: f.ServerURL, ServerKey: f.ServerKey, NodeID: f.NodeID, Addresses: f.Addresses,
		Hostname: f.Hostname, WantRunning: f.WantRunning, TLSCA: f.TLSCA, AdvertiseRoutes: f.AdvertiseRoutes, AcceptRoutes: f.AcceptRoutes, NoSNAT: f.NoSNAT,
		AdvertiseExitNode: f.AdvertiseExitNode, ExitNode: f.ExitNode, ExitNodeAllowLAN: f.ExitNodeAllowLAN, ExitDNSAddr: f.ExitDNSAddr, ExitDNSSuffix: f.ExitDNSSuffix}, nil
}

// Save replaces the stored State atomically (0600).
func (s *Store) Save(ctx context.Context, st core.State) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, _ := json.Marshal(file{V: 1, ServerURL: st.ServerURL, ServerKey: st.ServerKey, NodeID: st.NodeID, // drop: strings, ints, keys and prefixes always marshal
		Addresses: st.Addresses, Hostname: st.Hostname, WantRunning: st.WantRunning, TLSCA: st.TLSCA, // these fields always marshal
		AdvertiseRoutes: st.AdvertiseRoutes, AcceptRoutes: st.AcceptRoutes, NoSNAT: st.NoSNAT,
		AdvertiseExitNode: st.AdvertiseExitNode, ExitNode: st.ExitNode, ExitNodeAllowLAN: st.ExitNodeAllowLAN, ExitDNSAddr: st.ExitDNSAddr, ExitDNSSuffix: st.ExitDNSSuffix})
	if err := replace(s.path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("statestore: %w", err)
	}
	return nil
}

// LoadSSH returns the stored SSH settings, or the zero settings (SSH
// off) when there is no file. A file that is corrupt, of another
// version, readable by others, not owned by root (plan 8 row 17; a
// daemon not running as root may own it: it cannot serve SSH), a link,
// in a state directory others can write (atomicfs.ReadPrivate), or
// holding an invalid user (core.SSHSettings.Check) is an error, never a
// silent reset, and is left untouched.
func (s *Store) LoadSSH(ctx context.Context) (core.SSHSettings, error) {
	if err := ctx.Err(); err != nil {
		return core.SSHSettings{}, err
	}
	data, err := readSSHFile(filepath.Dir(s.sshPath), SSHName)
	if errors.Is(err, fs.ErrNotExist) {
		return core.SSHSettings{}, nil
	}
	if err != nil {
		return core.SSHSettings{}, fmt.Errorf("statestore: %w", err)
	}
	var f sshFile
	if err := strictjson.Decode(data, &f); err != nil {
		return core.SSHSettings{}, fmt.Errorf("statestore: %s is corrupt: %w", s.sshPath, err)
	}
	if f.V != 1 {
		return core.SSHSettings{}, fmt.Errorf("statestore: %s has version %d, want 1", s.sshPath, f.V)
	}
	set := core.SSHSettings{Enabled: f.Enabled, Users: f.Users, AllowRoot: f.AllowRoot, AllowSFTP: f.AllowSFTP}
	if err := set.Check(); err != nil {
		return core.SSHSettings{}, fmt.Errorf("statestore: %s is corrupt: %w", s.sshPath, err)
	}
	return set, nil
}

// SaveSSH replaces the stored SSH settings atomically (0600).
func (s *Store) SaveSSH(ctx context.Context, set core.SSHSettings) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, _ := json.Marshal(sshFile{V: 1, Enabled: set.Enabled, Users: set.Users, AllowRoot: set.AllowRoot, AllowSFTP: set.AllowSFTP}) // drop: bools and strings always marshal
	if err := replace(s.sshPath, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("statestore: %w", err)
	}
	return nil
}
