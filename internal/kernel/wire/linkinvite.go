package wire

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// Link invites and the accept route (plan 7 Phase 2, protocol-threats
// §2.2 and §2.3). The inviting server's admin prints a LinkInvite as one
// code and hands it to the other server's admin out of band. The other
// server dials the URL in the code, completes the link handshake straight
// to the key in the code (never GET KeyPath), and sends one Request on
// RouteLinkAccept with a LinkAcceptRequest body: the invite's ID and
// secret, its own URL and its overlay /48. The inviter answers one
// Response: a LinkAcceptResponse body, or an Error text. A dialer that
// pulls a feed sends RouteLinkFeed with a LinkFeedRequest body.
const (
	RouteLinkAccept = "accept" // LinkAcceptRequest, answered by a LinkAcceptResponse

	// LinkInvitePrefix starts every invite code; the rest is base32
	// (lowercase, no padding) of the payload and a 4-byte checksum (the
	// payload's SHA-256, cut).
	LinkInvitePrefix = "lnk1-"
	// MaxLinkURLLen bounds a link URL (one byte of length in the code).
	MaxLinkURLLen     = 200
	LinkInviteIDLen   = 8  // bytes of an invite ID (16 hex digits)
	LinkInviteKeyLen  = 32 // bytes of an invite secret
	linkInviteVersion = 1
	linkInviteSum     = 4
	// linkInviteFixed: version, flags, server key, ID, secret, URL length.
	linkInviteFixed = 2 + 32 + LinkInviteIDLen + LinkInviteKeyLen + 1
	// flagConfirm: the inviter confirms the accepter's key before the link
	// carries anything (the invite was not bound to a key).
	flagConfirm = 1
)

// linkB32 is the code's base32: RFC 4648 without padding, printed in
// lowercase (parsed in either case).
var linkB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// LinkInvite is what an invite code carries.
type LinkInvite struct {
	// Confirm: the inviter will confirm the accepter's key before the link
	// carries anything (informational; the invite was not bound to a key).
	Confirm   bool
	ServerKey keys.MachinePublic // the inviter's server key
	ID        [LinkInviteIDLen]byte
	Secret    [LinkInviteKeyLen]byte
	URL       string // where the inviter is dialed; at most MaxLinkURLLen bytes
}

// String is the invite code. It does not check i: an invite from
// ParseLinkInvite, or one with a non-empty URL of at most MaxLinkURLLen
// bytes, round-trips.
func (i LinkInvite) String() string {
	b := make([]byte, 0, linkInviteFixed+len(i.URL)+linkInviteSum)
	var flags byte
	if i.Confirm {
		flags |= flagConfirm
	}
	k := i.ServerKey.Raw32()
	b = append(b, linkInviteVersion, flags)
	b = append(b, k[:]...)
	b = append(b, i.ID[:]...)
	b = append(b, i.Secret[:]...)
	b = append(b, byte(len(i.URL)))
	b = append(b, i.URL...)
	sum := sha256.Sum256(b)
	b = append(b, sum[:linkInviteSum]...)
	return LinkInvitePrefix + strings.ToLower(linkB32.EncodeToString(b))
}

// IDText is the invite ID as the inviter lists it: 16 hex digits.
func (i LinkInvite) IDText() string { return hex.EncodeToString(i.ID[:]) }

// ParseLinkInvite parses an invite code (surrounding space ignored, any
// case). It checks the checksum before anything else, so a mistyped code
// fails here without any network I/O, then the version, the flags, a
// non-zero server key and a URL of printable text.
func ParseLinkInvite(s string) (LinkInvite, error) {
	body, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(s)), LinkInvitePrefix)
	if !ok {
		return LinkInvite{}, fmt.Errorf("wire: invite code: does not start with %q", LinkInvitePrefix)
	}
	b, err := linkB32.DecodeString(strings.ToUpper(body))
	switch {
	case err != nil:
		return LinkInvite{}, errors.New("wire: invite code: not a code (bad characters or length): was it copied whole?")
	case len(b) < linkInviteFixed+linkInviteSum:
		return LinkInvite{}, errors.New("wire: invite code: too short: was it copied whole?")
	}
	payload, sum := b[:len(b)-linkInviteSum], b[len(b)-linkInviteSum:]
	if want := sha256.Sum256(payload); string(want[:linkInviteSum]) != string(sum) {
		return LinkInvite{}, errors.New("wire: invite code: the checksum does not match: was it copied whole?")
	}
	var i LinkInvite
	ver, flags := payload[0], payload[1]
	rest := payload[2:]
	i.ServerKey = keys.MachinePublicFromRaw32([32]byte(rest[:32]))
	rest = rest[32:]
	i.ID, rest = [LinkInviteIDLen]byte(rest[:LinkInviteIDLen]), rest[LinkInviteIDLen:]
	i.Secret, rest = [LinkInviteKeyLen]byte(rest[:LinkInviteKeyLen]), rest[LinkInviteKeyLen:]
	n, url := int(rest[0]), rest[1:]
	i.URL, i.Confirm = string(url), flags&flagConfirm != 0
	switch {
	case ver != linkInviteVersion:
		return LinkInvite{}, fmt.Errorf("wire: invite code: version %d, this server knows %d", ver, linkInviteVersion)
	case flags&^flagConfirm != 0:
		return LinkInvite{}, fmt.Errorf("wire: invite code: unknown flags %#x", flags)
	case i.ServerKey.IsZero():
		return LinkInvite{}, errors.New("wire: invite code: zero server key")
	case n != len(url) || n == 0 || n > MaxLinkURLLen:
		return LinkInvite{}, fmt.Errorf("wire: invite code: URL of %d bytes (the length says %d), want 1 to %d", len(url), n, MaxLinkURLLen)
	}
	if err := checkText("URL", i.URL, MaxLinkURLLen); err != nil {
		return LinkInvite{}, fmt.Errorf("wire: invite code: %w", err)
	}
	return i, nil
}

// LinkAcceptRequest is the body of RouteLinkAccept: the invite's ID (16
// hex digits) and secret, and the accepting server's URL and overlay
// IPv6 /48. Validate checks the field shapes only; the inviter checks the
// rest against the invite and its own links.
type LinkAcceptRequest struct {
	InviteID string       `json:"invite_id"`
	Secret   []byte       `json:"secret"`
	URL      string       `json:"url"`
	Prefix   netip.Prefix `json:"prefix"`
}

// Validate checks a LinkAcceptRequest's field shapes.
func (r LinkAcceptRequest) Validate() error {
	id, err := hex.DecodeString(r.InviteID)
	switch {
	case err != nil || len(id) != LinkInviteIDLen || hex.EncodeToString(id) != r.InviteID:
		return fmt.Errorf("invite ID %q is not %d lowercase hex digits", r.InviteID, 2*LinkInviteIDLen)
	case len(r.Secret) != LinkInviteKeyLen:
		return fmt.Errorf("secret of %d bytes, want %d", len(r.Secret), LinkInviteKeyLen)
	case r.URL == "":
		return errors.New("no URL")
	case !validLinkPrefix(r.Prefix):
		return fmt.Errorf("prefix %s is not an IPv6 /48", r.Prefix)
	}
	return checkText("URL", r.URL, MaxLinkURLLen)
}

// LinkAcceptResponse is the inviter's answer to an accepted invite: the
// link's incarnation (random, non-zero; both servers keep it, and every
// feed request carries it), the inviter's overlay IPv6 /48, and whether
// the inviter still has to confirm the accepter's key (Pending).
type LinkAcceptResponse struct {
	Incarnation uint64       `json:"incarnation"`
	Prefix      netip.Prefix `json:"prefix"`
	Pending     bool         `json:"pending,omitempty"`
}

// Validate checks a LinkAcceptResponse's field shapes.
func (r LinkAcceptResponse) Validate() error {
	switch {
	case r.Incarnation == 0:
		return errors.New("zero incarnation")
	case !validLinkPrefix(r.Prefix):
		return fmt.Errorf("prefix %s is not an IPv6 /48", r.Prefix)
	}
	return nil
}

// LinkFeedRequest is the body of RouteLinkFeed: the incarnation of the
// link the dialer holds (0, or no body, for a static link) and the feed
// versions it speaks (LinkVersion; none = version 1).
type LinkFeedRequest struct {
	Incarnation uint64 `json:"incarnation,omitempty"`
	Versions    []int  `json:"versions,omitempty"`
}

func validLinkPrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == "" && p.Bits() == 48
}

// ParseLinkBody decodes a link request's or response's body as a T (a
// LinkAcceptRequest, LinkAcceptResponse or LinkFeedRequest) and validates
// it (ErrMalformed). An empty body is T's zero value: for a
// LinkFeedRequest that is a static link's; the other two then fail
// Validate.
func ParseLinkBody[T interface{ Validate() error }](b json.RawMessage) (T, error) {
	var v T
	if len(b) > 0 {
		if err := json.Unmarshal(b, &v); err != nil {
			return v, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
	}
	if err := v.Validate(); err != nil {
		return v, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return v, nil
}

// Validate checks that r lists at most MaxLinkVersions versions.
func (r LinkFeedRequest) Validate() error {
	if len(r.Versions) > MaxLinkVersions {
		return fmt.Errorf("%d versions, at most %d allowed", len(r.Versions), MaxLinkVersions)
	}
	return nil
}

// Speaks reports whether r lists version v.
func (r LinkFeedRequest) Speaks(v int) bool { return slices.Contains(r.Versions, v) }

// WriteLinkResponse writes the responder's answer to a request on route:
// body, or the refusal text errText when it is not "".
func WriteLinkResponse(w io.Writer, route string, body any, errText string) error {
	if errText != "" {
		body = nil
	}
	return writeFrame(w, MaxLinkRequestSize, route, envelope{V: Version, Route: route, Body: body, Error: errText})
}

// ReadLinkResponse reads the responder's answer (at most
// MaxLinkRequestSize bytes) with ReadRequest's errors.
func ReadLinkResponse(r io.Reader) (Response, error) {
	var resp Response
	err := readLinkFrame(r, MaxLinkRequestSize, nil, &resp, func() error { return resp.Validate() })
	return resp, err
}
