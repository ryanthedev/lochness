package wire

import (
	"net/netip"
	"time"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Admin API routes (lochness-server's adminapi adapter serves them, its
// CLI is the client). Every request carries "Authorization: Bearer <API
// key>".
const (
	AdminPathNodes       = "/api/v1/nodes"       // GET: []AdminNode
	AdminPathPreAuthKeys = "/api/v1/preauthkeys" // GET: []AdminPreAuthKey; POST AdminCreatePreAuthKey: AdminCreatedPreAuthKey
	// DELETE /api/v1/nodes/{id}; POST /api/v1/nodes/{id}/expire; POST
	// /api/v1/nodes/{id}/expiry with AdminSetExpiry; POST
	// /api/v1/nodes/{id}/tags with AdminSetTags. Each answers 204.

	// AdminPathPolicy: GET answers the policy document as it was set (200),
	// or 204 when there is none; PUT with a document as the body sets it
	// (200 with AdminPolicySet). AdminPathPolicyCheck: POST with a document checks it without
	// storing it (204). A refused document is a 400 whose body names the
	// field.
	AdminPathPolicy      = "/api/v1/policy"
	AdminPathPolicyCheck = "/api/v1/policy/check"
	// AdminPathRoutes: GET answers []AdminNodeRoutes. POST
	// /api/v1/nodes/{id}/routes/approve and /api/v1/nodes/{id}/routes/revoke
	// with AdminRoutes answer 204; a route that cannot be approved (or is
	// not approved, for revoke) is a 400 whose body says why.
	AdminPathRoutes = "/api/v1/routes"
	// AdminPathTelemetry: GET answers []AdminTelemetryEvent filtered by
	// optional node (ID or name), kind, since and limit query params.
	AdminPathTelemetry = "/api/v1/telemetry"
)

// AdminMaxRequestSize bounds an admin API request body.
const AdminMaxRequestSize = 4 << 10

// AdminNode is a node as the admin API lists it. Expired is the server's
// decision on its clock.
type AdminNode struct {
	ID        uint64             `json:"id"`
	Name      string             `json:"name"`
	Machine   keys.MachinePublic `json:"machine_key"`
	NodeKey   keys.NodePublic    `json:"node_key"`
	Addresses []netip.Prefix     `json:"addresses,omitempty"`
	Ephemeral bool               `json:"ephemeral,omitempty"`
	Created   time.Time          `json:"created"`
	LastSeen  time.Time          `json:"last_seen,omitzero"`
	KeyExpiry time.Time          `json:"key_expiry,omitzero"`
	NoExpiry  bool               `json:"no_expiry,omitempty"`
	Expired   bool               `json:"expired,omitempty"`
	Tags      []string           `json:"tags,omitempty"`
}

// AdminPreAuthKey is a pre-auth key as the admin API lists it (no
// secret).
type AdminPreAuthKey struct {
	ID        string    `json:"id"`
	Reusable  bool      `json:"reusable,omitempty"`
	Ephemeral bool      `json:"ephemeral,omitempty"`
	Used      bool      `json:"used,omitempty"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	Tags      []string  `json:"tags,omitempty"`
}

// AdminCreatePreAuthKey is the body of POST /api/v1/preauthkeys. Expiry
// is a Go duration ("1h").
type AdminCreatePreAuthKey struct {
	Reusable  bool     `json:"reusable,omitempty"`
	Ephemeral bool     `json:"ephemeral,omitempty"`
	Expiry    string   `json:"expiry"`
	Tags      []string `json:"tags,omitempty"`
}

// AdminCreatedPreAuthKey is the answer: the key text (shown only now) and
// its listing.
type AdminCreatedPreAuthKey struct {
	Key        string          `json:"key"`
	PreAuthKey AdminPreAuthKey `json:"preauthkey"`
}

// AdminSetExpiry is the body of POST /api/v1/nodes/{id}/expiry: either an
// RFC 3339 time or never.
type AdminSetExpiry struct {
	Expiry time.Time `json:"expiry,omitzero"`
	Never  bool      `json:"never,omitempty"`
}

// AdminPolicySet answers PUT /api/v1/policy. AllowsNothing: the policy
// now in force accepts no traffic between the registered nodes (no rules,
// or rules that match no node), so the CLI warns.
type AdminPolicySet struct {
	AllowsNothing bool `json:"allows_nothing,omitempty"`
}

// AdminNodeRoutes is one node's subnet routes as the admin API lists
// them: every route it advertises or has approved.
type AdminNodeRoutes struct {
	ID      uint64       `json:"id"`
	Name    string       `json:"name"`
	Expired bool         `json:"expired,omitempty"` // its node key expired: it serves no route until it re-authenticates
	Routes  []AdminRoute `json:"routes"`
}

// AdminRoute is one route of a node. Primary: peers route it to this
// node now. Refused is why the server refuses it ("" = it does not); a
// refused route is never approvable.
type AdminRoute struct {
	Prefix     netip.Prefix `json:"prefix"`
	Advertised bool         `json:"advertised,omitempty"`
	Approved   bool         `json:"approved,omitempty"`
	Primary    bool         `json:"primary,omitempty"`
	Refused    string       `json:"refused,omitempty"`
}

// AdminRoutes is the body of a route approval or revocation.
type AdminRoutes struct {
	Routes []netip.Prefix `json:"routes"`
}

// AdminSetTags is the body of POST /api/v1/nodes/{id}/tags: the node's
// new tags ("tag:NAME"; none clears them).
type AdminSetTags struct {
	Tags []string `json:"tags"`
}
