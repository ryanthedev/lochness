// Command labdns is a lab-only DNS responder (never shipped): the
// "internet" resolver of lab/scenarios/dns.sh, which a node's MagicDNS
// resolver forwards names outside the tailnet to. It answers every A
// query with one fixed address and every other query with no records
// (NOERROR), so a scenario can see that a name resolved through it.
//
// Layer: lab tool. Imports: stdlib only. Never internal/**.
package main
