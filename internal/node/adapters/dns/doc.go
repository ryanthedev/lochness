// Package dns is the node's MagicDNS resolver: it answers queries the
// host sends to the service address of the applied wire.DNSConfig (UDP
// port 53, IPv4) for the tailnet's names, forwards other names to the
// upstream resolvers, and turns the OS resolver configuration on and off
// through a consumer-declared OSConfigurator (dns/osdns on macOS and
// Linux; nil on iOS, where the app renders NEDNSSettings). The resolver
// is the node core's DNS port and the packet filter's LocalService: it
// sees packets at the TUN and writes answers back with Options.Inject,
// so no socket is bound on the service address and no peer can use it
// (every packet a peer sends to it is dropped). TCP to the service
// address is dropped too in v1: answering it needs a TCP stack; clients
// retry a truncated answer over TCP and then fail, so answers are sized
// to EDNS0's 1232 bytes to make that rare.
//
// Portable: no build tags, no os/exec (it is in the iOS graph).
//
// Layer: node adapter. Imports: the node core, the kernel,
// golang.org/x/net/dns/dnsmessage.
package dns
