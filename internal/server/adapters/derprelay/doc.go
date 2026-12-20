// Package derprelay is lochness-server's embedded DERP relay (driven by the
// HTTP listener, driving the server core's admission): tailscale.com's
// derpserver mounted at /derp, admitting only node keys the core accepts
// and dropping the connections of keys the core evicts. It also forwards
// over links (plan 7 Phase 4, link.go): packets for a linked server's
// nodes go to that link, and packets from a link are admitted frame by
// frame against the core's relay view and injected through a second
// in-process mesh client.
//
// Refusals are counted in Stats and logged through Options.Logf with the
// "derprelay: " prefix. One line escapes Logf: derpserver.Handler still
// prints a refused hijack ("Hijack failed: ...") through the global log
// package, which derprelay cannot redirect; Hijack logs the same refusal
// through Logf too.
package derprelay
