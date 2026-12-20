package sshserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/ryanthedev/lochness/internal/platform/atomicfs"
)

// HostKeyFile is the host key's file in the state directory: the node's
// own ed25519 key (OpenSSH PEM, 0600), apart from the system's /etc/ssh
// keys.
const HostKeyFile = "ssh_host_ed25519_key"

// maxHostKeyFile bounds the host key file read (an ed25519 key in
// OpenSSH PEM is about 400 bytes).
const maxHostKeyFile = 64 << 10

// The file system calls; tests replace them.
var (
	readKey   = func(dir, name string) ([]byte, error) { return atomicfs.ReadPrivate(dir, name, maxHostKeyFile) }
	createKey = atomicfs.CreateExclusive
)

// LoadHostKey reads the host key from dir, creating it the first time.
// It is read as the SSH settings are (atomicfs.ReadPrivate): through one
// descriptor, never through a link, a regular file of mode 0600 (or
// stricter) owned by root (or, for a daemon not running as root, by its
// user), in a state directory root owns and alone may write (when
// root), at most maxHostKeyFile bytes. A key created here is read back
// under the same checks. A key file failing them, or that does not
// parse, is an error and is left alone.
func LoadHostKey(dir string) (ssh.Signer, error) {
	path := filepath.Join(dir, HostKeyFile)
	data, err := readKey(dir, HostKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)                         // drop: crypto/rand never fails
		block, _ := ssh.MarshalPrivateKey(priv, "lochnessd mesh SSH host key") // drop: an ed25519 key always encodes
		if _, err = createKey(path, pem.EncodeToMemory(block), 0o600); err == nil {
			data, err = readKey(dir, HostKeyFile)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sshserver: host key %s: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("sshserver: host key %s: %w", path, err)
	}
	return signer, nil
}
