// Package strictjson decodes exactly one JSON value with no unknown
// fields and nothing but white space after it, as the node's state, key,
// static peer and local API inputs require.
//
// Layer: shared kernel (pure). Imports: the pure stdlib set.
package strictjson
