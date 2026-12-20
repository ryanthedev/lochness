// Package ipc is the driving adapter serving the lochnessd local API
// (kernel/localapi) over HTTP on a unix socket, driving the node core's
// Backend. The socket is 0660 and owned by a configurable group
// (lochnessd --socket-group, default lochness), or 0600 when there is no
// such group; each connection's peer credentials (SO_PEERCRED on Linux,
// LOCAL_PEERCRED on macOS) must be root, the daemon's own user or a group
// member. macOS and Linux only: iOS reaches the core through a Swift
// bridge instead.
//
// Layer: node adapter. Imports: node/core/**, kernel/**, platform/**,
// stdlib, golang.org/x/sys/....
package ipc
