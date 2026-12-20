// Command labstun is a lab-only STUN responder (never shipped). It answers
// STUN binding requests on one UDP address with the sender's address as
// seen by the responder, so cmd/labnat can classify the NAT in front of a
// lab node. lab/scenarios start one per internet IP.
//
// Layer: lab tool. Imports: stdlib, tailscale.com/net/stun. Never internal/**.
package main
