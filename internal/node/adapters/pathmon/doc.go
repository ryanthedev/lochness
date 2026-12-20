// Package pathmon is the driven adapter implementing the node core's
// LinkMonitor port for the iOS Network Extension. The extension cannot
// watch a route socket the way linkmon does; Swift's NWPathMonitor tells
// it about path changes instead, and nebridge passes each one to Update
// as a small JSON document. Update reads the interface addresses itself
// (net.Interfaces works inside the extension) and delivers the state on
// Changes, newest wins. Poke re-reads and re-delivers the last state
// (lc_wake) and reports whether it changed: the core rebinds on it only
// when it changed, so nebridge rebinds itself when it did not.
//
// Layer: node adapter. Imports: node/core, kernel/**, stdlib. It never
// imports another adapter and has no build tag.
package pathmon
