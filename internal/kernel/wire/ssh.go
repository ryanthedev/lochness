package wire

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Mesh SSH limits (plan 8): host keys a node publishes, users per grant,
// the length of a user name, and users in all of a netmap's grants
// together (what bounds MapResponse.SSH: about 40 bytes per user as
// JSON, under 3 MiB at the limit).
const (
	MaxSSHHostKeys    = 4
	MaxSSHHostKeyLen  = 1024 // bytes
	MaxSSHUsers       = 32
	MaxSSHUserLen     = 32 // bytes
	MaxNetmapSSHUsers = 1 << 16
)

// SSHGrant lets peer PeerID open SSH sessions to the netmap's own node
// as any of Users (and run sftp with SFTP). The server compiles one grant
// per peer from the first policy ssh rule covering the pair (first match
// wins: a later rule never adds users or sftp). A grant implies the two
// see each other, never that tcp/22 is open: the target's own filter
// admits SSH only from granted peers, and only while root enabled SSH
// there and the users are also allowed locally.
type SSHGrant struct {
	PeerID int64    `json:"peer_id"`
	Users  []string `json:"users"`
	SFTP   bool     `json:"sftp,omitempty"`
}

// Validate checks a grant: a positive peer ID and 1 to MaxSSHUsers
// distinct valid user names (CheckSSHUser).
func (g SSHGrant) Validate() error {
	if g.PeerID <= 0 {
		return fmt.Errorf("peer ID %d is not positive", g.PeerID)
	}
	if len(g.Users) == 0 || len(g.Users) > MaxSSHUsers {
		return fmt.Errorf("%d users, 1 to %d allowed", len(g.Users), MaxSSHUsers)
	}
	seen := make(map[string]bool, len(g.Users))
	for i, u := range g.Users {
		if err := CheckSSHUser(u); err != nil {
			return fmt.Errorf("user %d: %w", i, err)
		}
		if seen[u] {
			return fmt.Errorf("user %d: %q is listed twice", i, u)
		}
		seen[u] = true
	}
	return nil
}

// validateSSHGrants checks a netmap's grants: each valid, one per peer,
// at most MaxPeers, MaxNetmapSSHUsers users in all.
func validateSSHGrants(gs []SSHGrant) error {
	if len(gs) > MaxPeers {
		return fmt.Errorf("%d SSH grants, at most %d allowed", len(gs), MaxPeers)
	}
	users := 0
	seen := make(map[int64]bool, len(gs))
	for i, g := range gs {
		if err := g.Validate(); err != nil {
			return fmt.Errorf("SSH grant %d: %w", i, err)
		}
		if seen[g.PeerID] {
			return fmt.Errorf("SSH grant %d: peer %d has another grant", i, g.PeerID)
		}
		seen[g.PeerID] = true
		users += len(g.Users)
	}
	if users > MaxNetmapSSHUsers {
		return fmt.Errorf("%d SSH grant users in all, at most %d allowed", users, MaxNetmapSSHUsers)
	}
	return nil
}

// CheckSSHUser requires a local user name: 1 to MaxSSHUserLen bytes of
// A-Z, a-z, 0-9, '.', '_', '-' and '@', not starting with '-', '.' or
// '@' and not all digits (a uid, not a name). '@' is for macOS accounts
// made by a directory or single sign-on, whose only record name is an
// email address ("Jo.Doe@example.com"); clients split user@NAME at the
// last '@', as ssh does. Names reach login, dscl, id and getent
// as arguments, so nothing else is allowed: no '=' or '*' patterns, no
// '/', spaces or control characters. The error quotes no more than the
// name's length when it is too long.
func CheckSSHUser(u string) error {
	if u == "" || len(u) > MaxSSHUserLen {
		return fmt.Errorf("user name is %d bytes, 1 to %d allowed", len(u), MaxSSHUserLen)
	}
	digits := true
	for _, c := range []byte(u) {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '.', c == '_', c == '-', c == '@':
			digits = false
		default:
			return fmt.Errorf("user name %q: want A-Z, a-z, 0-9, '.', '_', '-' and '@' only", u)
		}
	}
	switch {
	case u[0] == '-' || u[0] == '.' || u[0] == '@':
		return fmt.Errorf("user name %q starts with %q", u, u[0])
	case digits:
		return fmt.Errorf("user name %q is all digits (a uid, not a name)", u)
	}
	return nil
}

// sshKeyTypes are the host key algorithms a node may publish.
var sshKeyTypes = map[string]bool{
	"ssh-ed25519":         true,
	"ecdsa-sha2-nistp256": true,
	"ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true,
	"ssh-rsa":             true,
}

// CheckSSHHostKeys checks a node's SSH host keys as published (MapRequest
// and Node.SSHHostKeys): at most MaxSSHHostKeys distinct keys, each one
// authorized_keys line of at most MaxSSHHostKeyLen bytes in exactly the
// form "TYPE BASE64": a type from a fixed list, one space, standard
// base64 whose key blob starts with the same type, and nothing else (no
// options, no comment, no line break), since clients write it into a
// known_hosts file. Errors quote no key text.
func CheckSSHHostKeys(ks []string) error {
	if len(ks) > MaxSSHHostKeys {
		return fmt.Errorf("%d SSH host keys, at most %d allowed", len(ks), MaxSSHHostKeys)
	}
	for i, k := range ks {
		if err := checkSSHHostKey(k); err != nil {
			return fmt.Errorf("SSH host key %d: %w", i, err)
		}
		for j := range i {
			if ks[j] == k {
				return fmt.Errorf("SSH host key %d repeats key %d", i, j)
			}
		}
	}
	return nil
}

func checkSSHHostKey(k string) error {
	if len(k) > MaxSSHHostKeyLen {
		return fmt.Errorf("%d bytes, at most %d allowed", len(k), MaxSSHHostKeyLen)
	}
	for _, c := range []byte(k) {
		if c < 0x20 || c > 0x7e {
			return errors.New("not printable ASCII on one line") // base64 decoding alone would skip CR and LF
		}
	}
	typ, b64, ok := strings.Cut(k, " ")
	if !ok || !sshKeyTypes[typ] {
		return errors.New(`not "TYPE BASE64" with TYPE one of ssh-ed25519, ecdsa-sha2-nistp256/384/521 and ssh-rsa`)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return errors.New("the key is not standard base64 (or has something after it)")
	}
	// The blob is an SSH string holding the type, then the key itself.
	if len(blob) < 4 || uint64(binary.BigEndian.Uint32(blob)) != uint64(len(typ)) || len(blob) <= 4+len(typ) || string(blob[4:4+len(typ)]) != typ {
		return fmt.Errorf("the key blob is not of type %s", typ)
	}
	return nil
}
