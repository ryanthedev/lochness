package control

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// The user name and the password pieces of secretURLs. They are made of
// letters no error text uses together, so that a leak of any two adjacent
// characters of one (as url.Parse's `invalid URL escape "%wk"` would be)
// is caught, not only a leak of the whole piece.
var secretParts = []string{"zqxu", "qjvk", "wkxq"}

// secretURLs put the parts in user info: each special character of a
// password, a URL that parses as something else, URLs that do not parse
// at all (before and after the user info is dropped) and well-formed ones.
var secretURLs = []string{
	"http://zqxu:qjvk/wkxq@host",       // '/' ends the authority early: the bug
	"http://zqxu:qjvk?wkxq@host",       // '?'
	"http://zqxu:qjvk#wkxq@host",       // '#'
	"http://zqxu:qjvk@wkxq@host",       // '@' in the password: well-formed
	"http://zqxu:qjvk%wkxq@host",       // '%' starting a bad escape ("%wk")
	"http://zqxu:%qjvk@host",           // a bad escape at the password's start
	"http://zqxu:qjvk%40wkxq@host",     // a good escape
	"http://zqxu:12/qjvk@host",         // parses: host zqxu, port 12, path /qjvk@host
	"http://zqxu:qjvk@host",            // well-formed
	"http://zqxu:qjvk@host:8080/",      // well-formed with a port
	"http://zqxu@host",                 // a user name only
	"zqxu:qjvk@host",                   // no scheme: parses as scheme zqxu
	"http:zqxu:qjvk@host",              // opaque
	"http:///zqxu:qjvk@host",           // the user info lands in the path
	"https://zqxu:qjvk/wkxq@host",      // https
	"HTTP://ZQXU:QJVK/WKXQ@HOST",       // upper case
	"ftp://zqxu:qjvk/wkxq@host",        // another scheme
	"http://zqxu:qj\x7fvk@host",        // a control character
	"http://[zqxu:qjvk/wkxq@host",      // a bracket before the user info
	"http://zqxu:qjvk/wkxq@host:bad",   // unparsable after the user info too
	"http://zqxu:qjvk/wkxq@ho st",      // a bad host after the user info
	"http://zqxu:qjvk/wkxq@[::1",       // an unclosed IPv6 literal
	"http://zqxu:qjvk#wkxq@host/%zz",   // a bad escape after the user info
	"http://host/zqxu:qjvk/wkxq@x",     // '@' in a path
	"http://zqxu:qjvk@host#frag@x",     // '@' in a fragment as well
	"zqxu:qjvk/wkxq@",                  // nothing after the '@'
	"http://zqxu:qjvk/wkxq@host?q=%zz", // a bad escape in a query
}

// leak returns the first secret part, or pair of adjacent characters of
// one, that text holds (ignoring case), or "".
func leak(text string) string {
	text = strings.ToLower(text)
	for _, p := range secretParts {
		for i := 0; i+2 <= len(p); i++ {
			if strings.Contains(text, p[i:i+2]) {
				return p
			}
		}
	}
	return ""
}

// checkErr fails t when err is nil or when its text, or that of any error
// it wraps, holds a secret part.
func checkErr(t *testing.T, what, raw string, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s(%q) = nil error, want a refusal", what, raw)
		return
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if p := leak(e.Error()); p != "" {
			t.Errorf("%s(%q): error %q leaks %q", what, raw, e, p)
		}
	}
}

// The fix: no error built from a server URL, and no log line, shows any
// part of its user info, whether or not url.Parse accepts the URL. Every
// entry point that takes a server URL is tried: CanonicalURL, the
// first-use key fetch and a client for a pinned key.
func TestServerURLUserinfoNeverEchoed(t *testing.T) {
	var logs logtest.Recorder
	dials := 0
	c := New(Options{Machine: key.NewMachine(), Logf: logs.Logf, Dial: func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("no dialing in this test")
	}})
	pinned := keys.MachinePublicFromRaw32([32]byte{7})
	for _, raw := range secretURLs {
		_, err := c.CanonicalURL(raw)
		checkErr(t, "CanonicalURL", raw, err)
		_, err = c.FetchServerKey(context.Background(), raw)
		checkErr(t, "FetchServerKey", raw, err)
		cl := c.Client(raw, pinned)
		_, err = cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey})
		checkErr(t, "Register", raw, err)
		err = cl.Map(context.Background(), wire.MapRequest{NodeKey: nodeKey}, func(*wire.MapResponse) error { return nil })
		checkErr(t, "Map", raw, err)
	}
	if dials != 0 {
		t.Errorf("%d dials for refused URLs", dials)
	}
	for _, l := range logs.Lines() {
		if p := leak(l); p != "" {
			t.Errorf("log line %q leaks %q", l, p)
		}
	}
}

// The reported case: the password's piece before the '/' used to show as
// the port. The refusal names the cause and shows the host.
func TestServerURLSlashInPassword(t *testing.T) {
	_, err := New(Options{Machine: key.NewMachine()}).CanonicalURL("http://admin:hunter2/x@host")
	if want := `control: server URL "http://[redacted]@host": user info is not supported`; err == nil || err.Error() != want {
		t.Fatalf("error %v, want %q", err, want)
	}
}

// The refusal keeps the order of the checks: a URL that is wrong in an
// earlier way says so, and quotes the URL without its user info.
func TestServerURLUserinfoReasons(t *testing.T) {
	c := New(Options{Machine: key.NewMachine()})
	for raw, want := range map[string]string{
		"https://u:p/x@host":    `control: server URL "https://[redacted]@host": user info is not supported`,
		"ftp://u:p@host":        `control: server URL "ftp://[redacted]@host": the scheme must be http or https`,
		"u:p/x@host":            `control: server URL "[redacted]@host": the scheme must be http or https`,
		"http://u:p/x@":         `control: server URL "http://[redacted]@": missing host`,
		"http://u:p@host":       `control: server URL "http://[redacted]@host": user info is not supported`,
		"http://host/a@b":       `control: server URL "http://[redacted]@b": user info is not supported`,
		"http://u:p/x@host:bad": `control: server URL: invalid port ":bad" after host`,
	} {
		if _, err := c.CanonicalURL(raw); err == nil || err.Error() != want {
			t.Errorf("CanonicalURL(%q) = %v, want %q", raw, err, want)
		}
	}
}
