// Package servicestack is the node's in-tunnel TCP services: a private
// userspace TCP/IP stack (gVisor) that answers TCP on the node's own
// overlay addresses inside the tunnel's packet path, never on an OS
// socket, so a host service on the same port (an sshd on *:22) keeps the
// LAN while lochness serves the mesh.
//
// A Stack is the packet filter's LocalService (chained after MagicDNS):
// Inbound takes a TCP segment from a peer when its destination is one of
// the node's own addresses (SetAddresses) and the stack has an endpoint
// for it, a listener on its port or one of its connections, and hands it
// to the stack; anything else (fragments, IPv6 extension headers, other
// addresses, other ports) goes on to the OS untouched. The stack's
// replies leave through Options.Inject (packetfilter's
// InjectOutboundWait) from the Stack's own goroutine, so the packet path
// never waits on them: a full path makes that goroutine wait, then the
// stack's own queue fills and its newest packets are dropped (counted in
// Stats.Overflow; TCP retransmits). Listen is the in-tunnel listener: its
// connections' RemoteAddr is the exact source of the peer's packets (an
// unmapped netip.AddrPort as *net.TCPAddr), and closing it gives the port
// back to the OS for new connections while open ones run on.
//
// Options.Hold keeps the filter's outbound path on (packetfilter's
// HoldOutbound) only while a listener exists or the stack still holds a
// connection, so a node with no in-tunnel service pays for none of it.
//
// Not in the iOS graph (buildcheck iosBannedPkgs): gVisor would not fit
// the extension's memory.
//
// Layer: node adapter. Imports: stdlib, gvisor.dev/gvisor/... Never
// another adapter: cmd/lochnessd composes it with packetfilter.
package servicestack
