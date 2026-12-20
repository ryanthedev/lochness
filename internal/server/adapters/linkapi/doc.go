// Package linkapi is the link channel between two linked lochness
// servers (plan 7): the responder at POST /link (mounted on the control
// listener with httpapi.Server.Handle), which serves a linked peer the
// nodes this server exports to it (core.ServeLinkFeed) and answers
// invite accepts (core.AcceptLinkInvite); the dialers (Run), one per
// active link, which pull what each peer exports and hand it to the core
// (core.OpenLinkFeed, one importer per feed session; core.LinkContact);
// and Accept, the accepting side of
// an invite. Both ends authenticate with their server keys over Noise IK
// under wire.LinkPrologue: the dialer pins the link's (or the code's)
// peer key, and the core authorizes the responder's side by the dialer's
// key. Every dial goes through a guard that refuses non-public addresses
// (unless Options.AllowPrivate). Frames are bounded (wire.MaxLinkFrame),
// charged to the frame and byte buckets from their length before their
// body is read, shape-checked before they are decoded and validated
// before the core sees them, and a snapshot passes a third bucket; a
// dialer listing no feed version this server
// speaks (wire.LinkVersion) gets one Refused frame. With Options.Relay,
// each active link also keeps a relay connection (wire.RouteLinkRelay,
// relay.go) carrying the DERP packets this server's relay forwards to
// the peer's nodes, and the peer's is served into the relay.
//
// Layer: server adapter. Imports: server/core/**, kernel/**, platform/**,
// stdlib, tailscale.com/types/key.
package linkapi
