package storetest

import (
	"encoding/base64"
	"encoding/binary"
	"sync"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// SeqRand is a deterministic core.Random: every Read continues one byte
// counter, so successive keys and IDs differ. It is safe for concurrent
// use.
type SeqRand struct {
	mu sync.Mutex
	n  byte
}

// NewSeqRand returns a SeqRand whose counter starts at start, so the first
// byte it yields is start+1.
func NewSeqRand(start byte) *SeqRand { return &SeqRand{n: start} }

// Read fills p with the next bytes of the counter (wrapping at 255).
func (r *SeqRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		r.n++
		p[i] = r.n
	}
	return len(p), nil
}

// MachineKey, NodeKey and DiscoKey return a distinct key per i: a type
// byte (1, 2, 3) then i's low two bytes, little-endian. For i < 256 this
// is the one-byte form ({type, i}) the fixtures used before.
func MachineKey(i int) keys.MachinePublic { return keys.MachinePublicFromRaw32(raw(1, i)) }

// NodeKey is MachineKey's node-key counterpart.
func NodeKey(i int) keys.NodePublic { return keys.NodePublicFromRaw32(raw(2, i)) }

// DiscoKey is MachineKey's disco-key counterpart.
func DiscoKey(i int) keys.DiscoPublic { return keys.DiscoPublicFromRaw32(raw(3, i)) }

func raw(kind byte, i int) [32]byte { return [32]byte{kind, byte(i), byte(i >> 8)} }

// SSHHostKey returns a distinct valid SSH host key per i
// (wire.CheckSSHHostKeys): "ssh-ed25519 BASE64", i's low two bytes in
// the key.
func SSHHostKey(i int) string {
	const typ = "ssh-ed25519"
	blob := append(binary.BigEndian.AppendUint32(nil, uint32(len(typ))), typ...)
	blob = binary.BigEndian.AppendUint32(blob, 32)
	k := raw(4, i)
	return typ + " " + base64.StdEncoding.EncodeToString(append(blob, k[:]...))
}
