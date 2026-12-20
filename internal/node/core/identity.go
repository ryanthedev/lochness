package core

import "github.com/ryanthedev/lochness/internal/kernel/keys"

// Identity is the node's set of public keys. The private halves stay in the
// adapter that implements it; the core never sees them.
type Identity interface {
	// MachinePublic is the long-term key the control channel authenticates.
	MachinePublic() keys.MachinePublic
	// NodePublic is the WireGuard key peers use.
	NodePublic() keys.NodePublic
	// DiscoPublic is the discovery key, new on every daemon start.
	DiscoPublic() keys.DiscoPublic
}
