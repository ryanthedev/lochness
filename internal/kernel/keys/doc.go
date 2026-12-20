// Package keys defines the public-key value types shared by the server and
// node cores: NodePublic, MachinePublic and DiscoPublic, with their text forms
// ("nodekey:<hex>", "mkey:<hex>", "discokey:<hex>"). It holds no private keys
// and does no cryptography.
//
// Layer: shared kernel (pure). Imports: the pure stdlib set only.
package keys
