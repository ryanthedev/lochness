package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

func testInvite() LinkInvite {
	i := LinkInvite{Confirm: true, ServerKey: keys.MachinePublicFromRaw32([32]byte{1, 2, 3}), URL: "https://alice.example:8443"}
	for j := range i.ID {
		i.ID[j] = byte(0xf0 + j)
	}
	for j := range i.Secret {
		i.Secret[j] = byte(j)
	}
	return i
}

// rawInvite is the code of payload as String builds it (checksum added),
// for payloads String would never build.
func rawInvite(payload []byte) string {
	sum := sha256.Sum256(payload)
	return LinkInvitePrefix + strings.ToLower(linkB32.EncodeToString(append(payload, sum[:linkInviteSum]...)))
}

func invitePayload(i LinkInvite) []byte {
	b, _ := linkB32.DecodeString(strings.ToUpper(strings.TrimPrefix(i.String(), LinkInvitePrefix)))
	return b[:len(b)-linkInviteSum]
}

func TestP7_2_LinkInviteRoundTrip(t *testing.T) {
	for _, in := range []LinkInvite{testInvite(), func() LinkInvite {
		i := testInvite()
		i.Confirm = false
		i.URL = strings.Repeat("u", MaxLinkURLLen)
		return i
	}()} {
		code := in.String()
		if !strings.HasPrefix(code, LinkInvitePrefix) || code != strings.ToLower(code) {
			t.Fatalf("code %q: want lowercase %s...", code, LinkInvitePrefix)
		}
		for _, s := range []string{code, " " + strings.ToUpper(code[:3]) + code[3:] + "\n", LinkInvitePrefix + strings.ToUpper(code[len(LinkInvitePrefix):])} {
			out, err := ParseLinkInvite(s)
			if err != nil || out != in {
				t.Fatalf("ParseLinkInvite(%q) = %+v, %v; want %+v", s, out, err, in)
			}
		}
	}
	if id := testInvite().IDText(); id != "f0f1f2f3f4f5f6f7" {
		t.Fatalf("IDText = %q", id)
	}
	// About 125 + 1.6 x URL characters (protocol-threats §2.2).
	if n := len(testInvite().String()); n > 125+2*len(testInvite().URL) {
		t.Fatalf("code of %d characters", n)
	}
}

func TestP7_2_LinkInviteRefused(t *testing.T) {
	good := testInvite().String()
	flip := []byte(good)
	flip[len(LinkInvitePrefix)+10] ^= 'a' ^ 'b' // one mistyped character
	if flip[len(LinkInvitePrefix)+10] == good[len(LinkInvitePrefix)+10] {
		t.Fatal("no flip")
	}
	mod := func(f func([]byte) []byte) string { return rawInvite(f(invitePayload(testInvite()))) }
	bad := map[string]string{
		"prefix":       "lnk2-" + good[len(LinkInvitePrefix):],
		"characters":   good + "!",
		"short":        LinkInvitePrefix + "aaaa",
		"truncated":    good[:len(good)-8],
		"typo":         string(flip),
		"version":      mod(func(b []byte) []byte { b[0] = 2; return b }),
		"flags":        mod(func(b []byte) []byte { b[1] = 2; return b }),
		"zero key":     mod(func(b []byte) []byte { clear(b[2:34]); return b }),
		"length short": mod(func(b []byte) []byte { b[linkInviteFixed-1]++; return b }),
		"no URL":       mod(func(b []byte) []byte { b[linkInviteFixed-1] = 0; return b[:linkInviteFixed] }),
		"long URL": rawInvite(append(append(invitePayload(testInvite())[:linkInviteFixed-1], MaxLinkURLLen+1),
			strings.Repeat("u", MaxLinkURLLen+1)...)),
		"control char": mod(func(b []byte) []byte { b[len(b)-1] = '\n'; return b }),
	}
	for name, code := range bad {
		if i, err := ParseLinkInvite(code); err == nil {
			t.Errorf("%s: accepted %+v", name, i)
		}
	}
	if _, err := ParseLinkInvite(string(flip)); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("typo: %v, want a checksum error", err)
	}
}

func validAccept() LinkAcceptRequest {
	return LinkAcceptRequest{InviteID: "00112233445566ff", Secret: make([]byte, LinkInviteKeyLen), URL: "http://bob.example:8080",
		Prefix: netip.MustParsePrefix("fd01:2:3::/48")}
}

func TestP7_2_LinkAcceptBodies(t *testing.T) {
	mod := func(f func(*LinkAcceptRequest)) LinkAcceptRequest { r := validAccept(); f(&r); return r }
	if err := validAccept().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]LinkAcceptRequest{
		"id short":   mod(func(r *LinkAcceptRequest) { r.InviteID = "0011" }),
		"id upper":   mod(func(r *LinkAcceptRequest) { r.InviteID = "00112233445566FF" }),
		"id not hex": mod(func(r *LinkAcceptRequest) { r.InviteID = "zz112233445566ff" }),
		"secret":     mod(func(r *LinkAcceptRequest) { r.Secret = r.Secret[1:] }),
		"no URL":     mod(func(r *LinkAcceptRequest) { r.URL = "" }),
		"long URL":   mod(func(r *LinkAcceptRequest) { r.URL = strings.Repeat("u", MaxLinkURLLen+1) }),
		"prefix /64": mod(func(r *LinkAcceptRequest) { r.Prefix = netip.MustParsePrefix("fd01:2:3::/64") }),
		"prefix v4":  mod(func(r *LinkAcceptRequest) { r.Prefix = netip.MustParsePrefix("10.0.0.0/8") }),
		"no prefix":  mod(func(r *LinkAcceptRequest) { r.Prefix = netip.Prefix{} }),
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("request %s: accepted", name)
		}
	}
	ok := LinkAcceptResponse{Incarnation: 1 << 63, Prefix: netip.MustParsePrefix("fd09::/48"), Pending: true}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]LinkAcceptResponse{
		"zero incarnation": {Prefix: ok.Prefix},
		"prefix":           {Incarnation: 1, Prefix: netip.MustParsePrefix("fd09::/47")},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("response %s: accepted", name)
		}
	}

	// Round trips through the envelopes, and ParseLinkBody.
	var buf bytes.Buffer
	if err := WriteLinkRequest(&buf, RouteLinkAccept, validAccept()); err != nil {
		t.Fatal(err)
	}
	req, err := ReadLinkRequest(&buf)
	got, perr := ParseLinkBody[LinkAcceptRequest](req.Body)
	if err != nil || req.Route != RouteLinkAccept || perr != nil || got.InviteID != validAccept().InviteID {
		t.Fatalf("accept request: %+v %v %+v", req, err, got)
	}
	if err := WriteLinkResponse(&buf, RouteLinkAccept, ok, ""); err != nil {
		t.Fatal(err)
	}
	resp, err := ReadLinkResponse(&buf)
	acc, perr := ParseLinkBody[LinkAcceptResponse](resp.Body)
	if err != nil || resp.Error != "" || perr != nil || acc != ok {
		t.Fatalf("accept response: %+v %v %+v", resp, err, acc)
	}
	if err := WriteLinkResponse(&buf, RouteLinkAccept, ok, "invalid invite"); err != nil {
		t.Fatal(err)
	}
	if resp, err := ReadLinkResponse(&buf); err != nil || resp.Error != "invalid invite" || len(resp.Body) != 0 {
		t.Fatalf("refusal: %+v %v", resp, err)
	}
	if _, err := ReadLinkResponse(bytes.NewReader(frame(`{"v":1,"route":"accept","error":"` + strings.Repeat("e", MaxErrorLen+1) + `"}`))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("long refusal: %v", err)
	}
	// Feed: no body is a static link's request; a body carries the
	// incarnation.
	if feed, err := ParseLinkBody[LinkFeedRequest](nil); err != nil || feed.Incarnation != 0 {
		t.Fatalf("empty feed body: %+v %v", feed, err)
	}
	if feed, err := ParseLinkBody[LinkFeedRequest](json.RawMessage(`{"incarnation":18446744073709551615}`)); err != nil || feed.Incarnation != 1<<64-1 {
		t.Fatalf("feed body: %+v %v", feed, err)
	}
	for name, b := range map[string]string{"not json": `{`, "wrong type": `{"incarnation":"x"}`} {
		if _, err := ParseLinkBody[LinkFeedRequest](json.RawMessage(b)); !errors.Is(err, ErrMalformed) {
			t.Errorf("feed body %s: %v", name, err)
		}
	}
	if _, err := ParseLinkBody[LinkAcceptRequest](nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("empty accept body: %v", err)
	}
	if err := WriteLinkResponse(io.Discard, RouteLinkAccept, strings.Repeat("b", MaxLinkRequestSize), ""); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized response: %v", err)
	}
}

// FuzzParseLinkInvite feeds arbitrary text to the invite code parser an
// admin runs on a code from someone else: it must never panic, and a code
// it accepts must print back to the same code (lowercased, trimmed).
func FuzzParseLinkInvite(f *testing.F) {
	f.Add(testInvite().String())
	f.Add(LinkInvitePrefix)
	f.Add(LinkInvitePrefix + "aaaaaaaa")
	f.Add(rawInvite(make([]byte, linkInviteFixed)))
	f.Fuzz(func(t *testing.T, s string) {
		i, err := ParseLinkInvite(s)
		if err != nil {
			return
		}
		if again, err := ParseLinkInvite(i.String()); err != nil || again != i {
			t.Fatalf("accepted %q does not round-trip: %+v %v", s, again, err)
		}
	})
}

// FuzzParseLinkAccept feeds arbitrary bytes to the accept request decoder
// a server runs for any dialer while it has an open invite: it must never
// panic, and what it accepts must pass Validate.
func FuzzParseLinkAccept(f *testing.F) {
	b, _ := json.Marshal(validAccept())
	f.Add(b)
	f.Add([]byte(`{"invite_id":"0011223344556677","secret":"","prefix":"fd00::/48"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseLinkBody[LinkAcceptRequest](b)
		if err != nil {
			return
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("accepted an invalid request: %v", err)
		}
	})
}
