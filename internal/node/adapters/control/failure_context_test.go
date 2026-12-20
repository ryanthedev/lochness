package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/kernel/wire"
)

// DW-11.3: each wait for a rate-limited call logs the route, the server's
// host and the attempt, out of how many a call makes.
func TestP5_DW_11_3_RateLimitLine(t *testing.T) {
	recordSleep(t)
	f, srv := newFakeServer(t)
	f.answer = okAnswer
	host := strings.TrimPrefix(srv, "http://")
	var logs logtest.Recorder
	c, cl := newClient(t, f, srv, Options{Rand: bytes.NewReader(bytes.Repeat([]byte{0x80, 0}, 1000)), Logf: logs.Logf})

	f.limit, f.retryAfter = 2, "1"
	if _, err := cl.Register(context.Background(), wire.RegisterRequest{NodeKey: nodeKey}); err != nil {
		t.Fatal(err)
	}
	f.limit = 1
	if _, err := c.FetchServerKey(context.Background(), srv); err != nil {
		t.Fatal(err)
	}
	want := []string{
		fmt.Sprintf("control: %s to %s rate limited (attempt 1 of 4), retrying in 1.25s", wire.RouteRegister, host),
		fmt.Sprintf("control: %s to %s rate limited (attempt 2 of 4), retrying in 1.25s", wire.RouteRegister, host),
		fmt.Sprintf("control: %s to %s rate limited (attempt 1 of 4), retrying in 1.25s", wire.KeyPath, host),
	}
	if got := logs.Lines(); len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("lines %q, want %q", got, want)
	}
}

// DW-11.3: an unparsable URL's error drops url.Parse's quote of the whole
// URL, so a password in it never shows.
func TestP5_DW_11_3_CanonicalHidesUserinfo(t *testing.T) {
	c := New(Options{Machine: key.NewMachine()})
	for _, raw := range []string{"http://u:secret@host:bad", "http://u:secret@host/%zz"} {
		_, err := c.CanonicalURL(raw)
		if err == nil || strings.Contains(err.Error(), "secret") || !strings.HasPrefix(err.Error(), "control: server URL") {
			t.Fatalf("CanonicalURL(%q) = %v", raw, err)
		}
	}
	_, err := c.CanonicalURL("http://u:secret@host:bad")
	if want := `control: server URL: invalid port ":bad" after host`; err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
}

// DW-11.3: urlCause unwraps only a *url.Error; any other error is kept.
func TestP5_DW_11_3_URLCause(t *testing.T) {
	inner := errors.New("inner")
	if got := urlCause(&url.Error{Op: "parse", URL: "http://u:secret@h", Err: inner}); got != inner {
		t.Fatalf("urlCause(*url.Error) = %v, want the inner error", got)
	}
	if got := urlCause(inner); got != inner {
		t.Fatalf("urlCause(plain) = %v, want it as is", got)
	}
}
