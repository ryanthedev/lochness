package keys

import (
	"encoding/hex"
	"fmt"
)

// Text-form prefixes. They match tailscale.com/types/key so that keys print
// the same way in logs and tools on both sides.
const (
	nodePrefix    = "nodekey:"
	machinePrefix = "mkey:"
	discoPrefix   = "discokey:"
)

// NodePublic is a node's WireGuard public key. The zero value is the zero
// key; it is comparable and usable as a map key.
type NodePublic struct{ k [32]byte }

// MachinePublic is a machine's long-term public key, the identity the
// control channel authenticates.
type MachinePublic struct{ k [32]byte }

// DiscoPublic is a node's per-start discovery public key.
type DiscoPublic struct{ k [32]byte }

// NodePublicFromRaw32 returns the NodePublic with the given raw bytes.
func NodePublicFromRaw32(raw [32]byte) NodePublic { return NodePublic{raw} }

// MachinePublicFromRaw32 returns the MachinePublic with the given raw bytes.
func MachinePublicFromRaw32(raw [32]byte) MachinePublic { return MachinePublic{raw} }

// DiscoPublicFromRaw32 returns the DiscoPublic with the given raw bytes.
func DiscoPublicFromRaw32(raw [32]byte) DiscoPublic { return DiscoPublic{raw} }

// Raw32 returns the raw key bytes.
func (k NodePublic) Raw32() [32]byte { return k.k }

// Raw32 returns the raw key bytes.
func (k MachinePublic) Raw32() [32]byte { return k.k }

// Raw32 returns the raw key bytes.
func (k DiscoPublic) Raw32() [32]byte { return k.k }

// IsZero reports whether k is the zero key.
func (k NodePublic) IsZero() bool { return k.k == [32]byte{} }

// IsZero reports whether k is the zero key.
func (k MachinePublic) IsZero() bool { return k.k == [32]byte{} }

// IsZero reports whether k is the zero key.
func (k DiscoPublic) IsZero() bool { return k.k == [32]byte{} }

// String returns the text form "nodekey:<64 hex digits>".
func (k NodePublic) String() string { return string(appendKey(nil, nodePrefix, k.k)) }

// String returns the text form "mkey:<64 hex digits>".
func (k MachinePublic) String() string { return string(appendKey(nil, machinePrefix, k.k)) }

// String returns the text form "discokey:<64 hex digits>".
func (k DiscoPublic) String() string { return string(appendKey(nil, discoPrefix, k.k)) }

// MarshalText implements encoding.TextMarshaler. The zero key marshals as
// the prefix followed by 64 zeros and round-trips through UnmarshalText.
func (k NodePublic) MarshalText() ([]byte, error) { return appendKey(nil, nodePrefix, k.k), nil }

// MarshalText implements encoding.TextMarshaler.
func (k MachinePublic) MarshalText() ([]byte, error) {
	return appendKey(nil, machinePrefix, k.k), nil
}

// MarshalText implements encoding.TextMarshaler.
func (k DiscoPublic) MarshalText() ([]byte, error) { return appendKey(nil, discoPrefix, k.k), nil }

// UnmarshalText implements encoding.TextUnmarshaler. It accepts only the
// "nodekey:" form; on error k is unchanged.
func (k *NodePublic) UnmarshalText(b []byte) error { return parseKey(&k.k, b, nodePrefix) }

// UnmarshalText implements encoding.TextUnmarshaler. It accepts only the
// "mkey:" form; on error k is unchanged.
func (k *MachinePublic) UnmarshalText(b []byte) error { return parseKey(&k.k, b, machinePrefix) }

// UnmarshalText implements encoding.TextUnmarshaler. It accepts only the
// "discokey:" form; on error k is unchanged.
func (k *DiscoPublic) UnmarshalText(b []byte) error { return parseKey(&k.k, b, discoPrefix) }

func appendKey(dst []byte, prefix string, k [32]byte) []byte {
	dst = append(dst, prefix...)
	return hex.AppendEncode(dst, k[:])
}

// parseKey decodes "<prefix><64 hex digits>" into out. It writes out only on
// success. Errors do not echo the input.
func parseKey(out *[32]byte, b []byte, prefix string) error {
	if len(b) < len(prefix) || string(b[:len(prefix)]) != prefix {
		return fmt.Errorf("keys: missing %q prefix", prefix)
	}
	digits := b[len(prefix):]
	if len(digits) != 2*len(out) {
		return fmt.Errorf("keys: %s key has %d hex digits, want %d", prefix, len(digits), 2*len(out))
	}
	var raw [32]byte
	if _, err := hex.Decode(raw[:], digits); err != nil {
		return fmt.Errorf("keys: %s key is not valid hex", prefix)
	}
	*out = raw
	return nil
}
