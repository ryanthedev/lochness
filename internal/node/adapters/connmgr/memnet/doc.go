// Package memnet is an in-memory UDP network for connmgr tests and the
// e2e harness: batchconn.Conn sockets on made-up addresses, delivered
// through bounded queues (a full queue drops, as UDP does), Deliver for
// datagrams with any source address, NATs with endpoint-independent or
// endpoint-dependent mapping and filtering or that block UDP, a tap that sees every
// datagram (to capture and replay one), and a net.PacketConn view of a
// socket.
//
// Layer: node adapter (connmgr test support). Imports: stdlib,
// connmgr/batchconn.
package memnet
