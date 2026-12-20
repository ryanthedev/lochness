// Package batchconn is connmgr's UDP socket seam: a Conn reads and writes
// a batch of datagrams per call into caller-owned buffers. On Linux it
// issues recvmmsg/sendmmsg through the socket's syscall.RawConn with
// preallocated headers (no per-datagram allocation; x/net's ReadBatch
// allocates a net.IP and *net.UDPAddr per message), with UDP GRO/GSO
// behind runtime probes and the LOCHNESS_DISABLE_GRO / LOCHNESS_DISABLE_GSO
// kill switches, and reports the kernel's SO_RXQ_OVFL drop counter. Other
// systems read and write one datagram per call.
//
// Layer: node adapter (part of connmgr). Imports: stdlib, kernel/logf,
// golang.org/x/sys/unix (Linux).
package batchconn
