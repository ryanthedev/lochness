// Package policy is the ACL policy: its JSON document (Parse, strict and
// bounded, every error naming the field), and the compiler that turns it,
// for a set of nodes, into the peers each node may see and the inbound
// filter rules (wire.FilterRule) its netmap carries (Resolve, Compile).
//
// The document (plan 3 Phase 3; our own format, not Tailscale's):
//
//	{
//	  "groups": {"group:dev": ["node:3", "tag:laptop"]},
//	  "rules": [
//	    {"src": ["group:dev"], "dst": ["tag:web"], "ports": ["22", "8000-8099"],
//	     "proto": ["tcp"], "comment": "developers to the web servers"}
//	  ]
//	}
//
// A selector (src, dst) is "*" (every node; as a source, any address),
// "group:NAME" (a group defined in groups), "tag:NAME" (the nodes
// carrying the tag, from their pre-auth key or the admin), "node:ID" (the
// node with that server-assigned ID, never reused) or an IP address or
// prefix (the nodes with an address inside it; as a source, the prefix
// itself). Node names are not selectors: a node chooses its own name.
// Group members are node:ID and tag:NAME selectors. "internet" is
// reserved for exit nodes (plan 3 Phase 7).
//
// Ports ("22", "1000-2000", "*"; none = every port) apply to TCP, UDP and
// SCTP. Proto is a list of "tcp", "udp", "sctp" and "icmp" (ICMPv4 and
// ICMPv6); none = every IP protocol when the rule has no ports, or TCP
// and UDP when it has. A rule with ports cannot name icmp.
//
// No policy (nil) allows every node to reach every other; a policy denies
// everything its rules do not allow, so a document without rules denies
// all. A node sees a peer when a rule allows traffic between them in
// either direction.
//
// SSH (plan 8): an optional "ssh" list of rules
//
//	{"src": ["group:dev"], "dst": ["tag:work"], "users": ["alice"], "sftp": true, "comment": "..."}
//
// grants mesh SSH. Src and dst are node:ID, tag:NAME and group:NAME only
// ("*", "internet", addresses, prefixes and link:NAME are refused), and
// users are explicit local user names (no patterns). Each destination
// node's netmap carries one wire.SSHGrant per source node, by peer ID,
// from the first rule covering the pair. A grant implies that the two
// see each other, never a filter rule: a rule opening tcp/22 grants no
// SSH, and a grant opens no port (the target admits SSH itself, only
// where root enabled it and allows the user locally). No policy grants
// no SSH, and linked nodes never get a grant.
//
// Links (plan 7): a linked network's nodes are never in the node set. Its
// link rules (ParseLinkRule, stored with the link, never in the document)
// pair "link:NAME" with local "*", tag:NAME and node:ID selectors; they
// compile next to the policy, under the same budgets, and only for local
// nodes exported to the link. A "link:NAME" source compiles to the peer's
// /48. Once a link exists, a "*" source, no policy and literal source
// prefixes never cover a linked /48 (anySrc), so neither a local "*" nor
// the absence of a policy lets an imported node in; a link without rules
// lets nothing cross.
//
// Layer: server core (pure). Imports: the pure stdlib set, kernel/**.
package policy
