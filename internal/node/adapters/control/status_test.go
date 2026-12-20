package control

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/wire"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
	"github.com/ryanthedev/lochness/internal/platform/tskey"
)

// DW-4.3: a non-429 answer reads exactly as control's errors always have,
// from the status and the (capped, trimmed) body, even with a Retry-After,
// and unwraps to the shared *httpx.StatusError.
func TestP5_DW_4_3_NonRateLimitedAnswer(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
		Header: http.Header{"Retry-After": {"5"}}, Body: io.NopCloser(strings.NewReader("  busy\n"))}
	err := statusError(resp, http.StatusOK)
	if want := `control: server answered "503 Service Unavailable": "busy"`; err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %s", err, want)
	}
	var se *httpx.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusServiceUnavailable || !se.HasRetryAfter || se.RetryAfter != 5*time.Second {
		t.Fatalf("unwrapped %+v", se)
	}
	var rl *rateLimitedError
	if errors.As(err, &rl) {
		t.Fatal("a 503 is not a rate limit")
	}
}

// DW-4.3: the body quoted in the error is capped at httpx.MaxErrorBody
// bytes, as control's own cap was.
func TestP5_DW_4_3_BodyCapped(t *testing.T) {
	long := strings.Repeat("x", httpx.MaxErrorBody+50)
	resp := &http.Response{StatusCode: http.StatusBadGateway, Status: "502 Bad Gateway", Body: io.NopCloser(strings.NewReader(long))}
	want := `control: server answered "502 Bad Gateway": "` + long[:httpx.MaxErrorBody] + `"`
	if err := statusError(resp, http.StatusSwitchingProtocols); err == nil || err.Error() != want {
		t.Fatalf("err = %v", err)
	}
}

// DW-4.3: the wanted status is no error, and a 429 keeps control's own
// error type and text, not the shared one.
func TestP5_DW_4_3_WantedAndRateLimited(t *testing.T) {
	if err := statusError(&http.Response{StatusCode: http.StatusSwitchingProtocols}, http.StatusSwitchingProtocols); err != nil {
		t.Fatalf("wanted status: %v", err)
	}
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests",
		Header: http.Header{"Retry-After": {"7"}}, Body: io.NopCloser(strings.NewReader("slow down"))}
	err := statusError(resp, http.StatusOK)
	if want := "control: rate limited by the server (Retry-After 7s)"; err == nil || err.Error() != want {
		t.Fatalf("429: %v, want %s", err, want)
	}
	var se *httpx.StatusError
	if errors.As(err, &se) {
		t.Fatal("a 429 unwraps to the shared StatusError")
	}
}

// readRecorder fails the test on any Read: a 429's body must not be read.
type readRecorder struct{ t *testing.T }

func (r readRecorder) Read([]byte) (int, error) {
	r.t.Error("a 429 body was read")
	return 0, io.EOF
}

// A 429's body is never read (as on main), with or without Retry-After,
// and the response's own Body is left in place for the caller to close.
func TestStatusError429BodyNotRead(t *testing.T) {
	for _, ra := range []string{"", "2"} {
		body := io.NopCloser(readRecorder{t})
		resp := &http.Response{StatusCode: http.StatusTooManyRequests, Status: "429 Too Many Requests",
			Header: http.Header{"Retry-After": {ra}}, Body: body}
		var rl *rateLimitedError
		if err := statusError(resp, http.StatusOK); !errors.As(err, &rl) {
			t.Fatalf("Retry-After %q: %v", ra, err)
		}
		if resp.Body != body {
			t.Fatal("statusError replaced the caller's Body")
		}
	}
}

// withholding429Server answers every request with a 429 that has no
// Content-Length and a partial body, and keeps the connection open until
// the client closes it, so reading the body would block.
func withholding429Server(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				io.WriteString(conn, "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\n\r\npartial") // drop: the client sees what arrives
				io.Copy(io.Discard, conn)                                                               // drop: held open until the client closes
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

// A 429 whose body never ends is answered at once on /key and on the
// upgrade: the retries run and the rate-limit error comes back, rather
// than the read waiting for the ctx.
func TestRateLimitedWithheldBodyReturnsAtOnce(t *testing.T) {
	waits := recordSleep(t)
	url := withholding429Server(t)
	c := New(Options{Machine: key.NewMachine()})
	calls := map[string]func(context.Context) error{
		"key": func(ctx context.Context) error { _, err := c.FetchServerKey(ctx, url); return err },
		"upgrade": func(ctx context.Context) error {
			_, err := c.Client(url, tskey.FromMachine(key.NewMachine().Public())).Register(ctx, wire.RegisterRequest{NodeKey: nodeKey})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			*waits = nil
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			start := time.Now()
			err := call(ctx)
			var rl *rateLimitedError
			if !errors.As(err, &rl) || len(*waits) != maxRateRetries {
				t.Fatalf("%v, waits %v", err, *waits)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("took %v", d)
			}
		})
	}
}

// heldAnswerDial is a Dial whose server answers every request with the
// parts of resp, the later ones late after the one before, and holds the
// connection open until the client closes it.
func heldAnswerDial(late time.Duration, resp ...string) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			br := bufio.NewReader(far)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			for i, p := range resp {
				if i > 0 {
					time.Sleep(late)
				}
				io.WriteString(far, p) // drop: the client sees what arrives
			}
			io.Copy(io.Discard, br) // drop: held open until the client closes
		}()
		return near, nil
	}
}

// An answer other than the wanted one whose body is shorter than its
// Content-Length, on a connection the server holds open, fails within
// httpx.ErrorBodyWait on /key and on the upgrade, with the status and the
// bytes that came; a full body fails at once, and a remainder that comes
// within the bound is kept. None waits for the call's 30 s context.
func TestHeldAnswerBodyFailsWithinBound(t *testing.T) {
	const head = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 10\r\n\r\n"
	for _, tc := range []struct {
		name     string
		parts    []string
		late     time.Duration
		took     time.Duration
		wantBody string
	}{
		{"short body", []string{head + "busy"}, 0, httpx.ErrorBodyWait, "busy"},
		{"full body", []string{head + "busy, sorr"}, 0, 0, "busy, sorr"},
		{"remainder within the bound", []string{head + "busy", ", sorr"}, time.Second, time.Second, "busy, sorr"},
	} {
		for name, call := range map[string]func(context.Context, *Connector) error{
			"key": func(ctx context.Context, c *Connector) error {
				_, err := c.FetchServerKey(ctx, "http://server")
				return err
			},
			"upgrade": func(ctx context.Context, c *Connector) error {
				_, err := c.Client("http://server", tskey.FromMachine(key.NewMachine().Public())).Register(ctx, wire.RegisterRequest{NodeKey: nodeKey})
				return err
			},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := New(Options{Machine: key.NewMachine(), Dial: heldAnswerDial(tc.late, tc.parts...)})
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					start := time.Now()
					err := call(ctx, c)
					want := `control: server answered "503 Service Unavailable": "` + tc.wantBody + `"`
					if err == nil || err.Error() != want {
						t.Fatalf("err %v, want %s", err, want)
					}
					if took := time.Since(start); took != tc.took {
						t.Fatalf("took %v, want %v", took, tc.took)
					}
				})
			})
		}
	}
}
