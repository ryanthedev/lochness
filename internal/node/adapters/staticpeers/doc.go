// Package staticpeers is the driving adapter that reads a static peer file
// (lab/dev: own addresses, listen port, peers with keys and endpoints) and
// applies it through the node core Reconciler.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**, stdlib.
package staticpeers
