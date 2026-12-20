// Command labnat is a lab-only NAT classifier (never shipped). From one UDP
// socket it sends a STUN binding request to each of two or more responders
// (cmd/labstun on different internet IPs) and prints EIM when every
// responder saw the same mapped address (endpoint-independent mapping) or
// EDM when they differ (endpoint-dependent mapping).
//
// Layer: lab tool. Imports: stdlib, tailscale.com/net/stun. Never internal/**.
package main
