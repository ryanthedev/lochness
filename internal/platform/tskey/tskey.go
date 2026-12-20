package tskey

import (
	"go4.org/mem"
	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// ToNode converts a kernel node key to its tailscale.com form.
func ToNode(k keys.NodePublic) key.NodePublic {
	raw := k.Raw32()
	return key.NodePublicFromRaw32(mem.B(raw[:]))
}

// FromNode converts a tailscale.com node key to its kernel form.
func FromNode(k key.NodePublic) keys.NodePublic { return keys.NodePublicFromRaw32(k.Raw32()) }

// ToMachine converts a kernel machine key to its tailscale.com form.
func ToMachine(k keys.MachinePublic) key.MachinePublic {
	raw := k.Raw32()
	return key.MachinePublicFromRaw32(mem.B(raw[:]))
}

// FromMachine converts a tailscale.com machine key to its kernel form.
// key.MachinePublic has no Raw32, so the bytes come from UntypedBytes.
func FromMachine(k key.MachinePublic) keys.MachinePublic {
	var raw [32]byte
	copy(raw[:], k.UntypedBytes())
	return keys.MachinePublicFromRaw32(raw)
}

// ToDisco converts a kernel disco key to its tailscale.com form.
func ToDisco(k keys.DiscoPublic) key.DiscoPublic {
	raw := k.Raw32()
	return key.DiscoPublicFromRaw32(mem.B(raw[:]))
}

// FromDisco converts a tailscale.com disco key to its kernel form.
func FromDisco(k key.DiscoPublic) keys.DiscoPublic { return keys.DiscoPublicFromRaw32(k.Raw32()) }
