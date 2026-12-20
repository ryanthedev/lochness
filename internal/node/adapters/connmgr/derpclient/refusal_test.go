package derpclient

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/types/key"

	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/connmgr/derpclient/derpfake"
	"github.com/ryanthedev/lochness/internal/platform/httpx"
)

// refuse answers the upgrade request on nc with resp and, unless hold,
// closes nc; held, it keeps nc open until the client closes it.
func refuse(nc net.Conn, resp string, hold bool) {
	br := bufio.NewReader(nc)
	http.ReadRequest(br)
	io.WriteString(nc, resp)
	if hold {
		io.Copy(io.Discard, br) // until the client closes its end
	}
	nc.Close()
}

const refusalBody = "too many DERP connections"

func refusal(retryAfter string) string {
	h := "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 25\r\n"
	if retryAfter != "" {
		h += "Retry-After: " + retryAfter + "\r\n"
	}
	return h + "\r\n" + refusalBody
}

// DW-5.3: a refused upgrade's error carries the status, the body and,
// when the relay sent one, the Retry-After (run honours it: DW-16.4).
func TestP5_DW_5_3_RefusalLogged(t *testing.T) {
	for _, tc := range []struct {
		name, retryAfter string
		wantRetry        bool
	}{
		{"with Retry-After", "5", true},
		{"without Retry-After", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs logtest.Recorder
				dial := derpfake.Pipe(func(_ int, nc net.Conn) { refuse(nc, refusal(tc.retryAfter), false) })
				c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: dial, Logf: logs.Logf})
				defer c.Close()
				synctest.Wait()
				lines := logs.Lines()
				if c.Stats().ConnectFailures != 1 || len(lines) != 1 {
					t.Fatalf("stats %+v, logs %q", c.Stats(), lines)
				}
				l := lines[0]
				if !strings.Contains(l, `upgrade refused: server answered "503 Service Unavailable": "too many DERP connections"`) ||
					strings.Contains(l, "retry after 5s") != tc.wantRetry || !tc.wantRetry && strings.Contains(l, "retry after") {
					t.Fatalf("log %q", l)
				}
			})
		})
	}
}

// DW-5.3: handshake returns the refusal wrapped around the
// *httpx.StatusError, so a caller can read the code and Retry-After.
func TestP5_DW_5_3_RefusalWrapsStatusError(t *testing.T) {
	for _, tc := range []struct {
		retryAfter string
		want       httpx.StatusError
	}{
		{"5", httpx.StatusError{Code: 503, Status: "503 Service Unavailable", Body: refusalBody, RetryAfter: 5 * time.Second, HasRetryAfter: true}},
		{"", httpx.StatusError{Code: 503, Status: "503 Service Unavailable", Body: refusalBody}},
	} {
		near, far := net.Pipe()
		go refuse(far, refusal(tc.retryAfter), false)
		c := &Client{}
		_, _, err := c.handshake(context.Background(), near, region(key.NewNode().Public()).Nodes[0])
		near.Close()
		var se *httpx.StatusError
		if !errors.As(err, &se) || *se != tc.want || !strings.HasPrefix(err.Error(), "upgrade refused: ") {
			t.Fatalf("Retry-After %q: err %v (%+v), want %+v", tc.retryAfter, err, se, tc.want)
		}
	}
}

// A refusal whose body has no declared length (close-delimited or
// chunked), on a connection the relay keeps open, fails at once as on
// main: the body is not read, so the attempt does not wait for the
// connect timeout, and the error carries the status with an empty body.
func TestRefusalOfUnknownLengthFailsAtOnce(t *testing.T) {
	for _, tc := range []struct{ name, resp string }{
		{"close-delimited", "HTTP/1.1 503 Service Unavailable\r\n\r\nbusy"},
		{"chunked", "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbusy\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs logtest.Recorder
				dial := derpfake.Pipe(func(_ int, nc net.Conn) { refuse(nc, tc.resp, true) })
				start := time.Now()
				c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: dial, Logf: logs.Logf, ConnectTimeout: 3 * time.Second})
				defer c.Close()
				synctest.Wait() // every goroutine is blocked: the attempt has ended and backoff is waiting
				if took := time.Since(start); c.Stats().ConnectFailures != 1 || took != 0 {
					t.Fatalf("stats %+v after %v, want one failure at once", c.Stats(), took)
				}
				if l := logs.Lines(); len(l) != 1 || !strings.Contains(l[0], `upgrade refused: server answered "503 Service Unavailable": ""`) ||
					strings.Contains(l[0], "not admitted") {
					t.Fatalf("logs %q", l)
				}
			})
		})
	}
}

// A refusal whose relay holds the connection open fails within
// httpx.ErrorBodyWait whatever its body does: a body shorter than its
// Content-Length fails at the bound with the bytes that came, a full body
// fails at once, and a remainder that comes within the bound is kept. No
// attempt waits for the 10 s connect timeout.
func TestRefusalWithHeldBodyFailsWithinBound(t *testing.T) {
	const head = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 25\r\n\r\n"
	for _, tc := range []struct {
		name     string
		parts    []string      // written with late between them
		late     time.Duration // before each part after the first
		took     time.Duration
		wantBody string
	}{
		{"short body", []string{head + "too many"}, 0, httpx.ErrorBodyWait, "too many"},
		{"full body", []string{head + refusalBody}, 0, 0, refusalBody},
		{"remainder within the bound", []string{head + "too many", " DERP connections"}, time.Second, time.Second, refusalBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs logtest.Recorder
				dial := derpfake.Pipe(func(_ int, nc net.Conn) {
					br := bufio.NewReader(nc)
					http.ReadRequest(br)
					for i, p := range tc.parts {
						if i > 0 {
							time.Sleep(tc.late)
						}
						io.WriteString(nc, p)
					}
					io.Copy(io.Discard, br) // held until the client closes its end
					nc.Close()
				})
				start := time.Now()
				c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: dial, Logf: logs.Logf})
				defer c.Close()
				if tc.took > 0 {
					time.Sleep(tc.took - time.Nanosecond)
					synctest.Wait()
					if n := c.Stats().ConnectFailures; n != 0 {
						t.Fatalf("%d failures before %v", n, tc.took)
					}
					time.Sleep(time.Nanosecond)
				}
				synctest.Wait() // the attempt has ended and backoff is waiting
				if took := time.Since(start); c.Stats().ConnectFailures != 1 || took != tc.took {
					t.Fatalf("stats %+v after %v, want one failure after %v", c.Stats(), took, tc.took)
				}
				want := fmt.Sprintf(`upgrade refused: server answered "503 Service Unavailable": %q`, tc.wantBody)
				if l := logs.Lines(); len(l) != 1 || !strings.Contains(l[0], want) || strings.Contains(l[0], "not admitted") {
					t.Fatalf("logs %q, want %s", l, want)
				}
			})
		})
	}
}

// handshake itself bounds a held short body, also without a connect
// deadline, and returns the *httpx.StatusError with the status and the
// bytes that came.
func TestHandshakeBoundsHeldShortBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		defer near.Close()
		go refuse(far, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 25\r\nRetry-After: 5\r\n\r\ntoo", true)
		start := time.Now()
		c := &Client{}
		_, _, err := c.handshake(context.Background(), near, region(key.NewNode().Public()).Nodes[0])
		var se *httpx.StatusError
		want := httpx.StatusError{Code: 503, Status: "503 Service Unavailable", Body: "too", RetryAfter: 5 * time.Second, HasRetryAfter: true}
		if !errors.As(err, &se) || *se != want || !strings.HasPrefix(err.Error(), "upgrade refused: ") {
			t.Fatalf("err %v (%+v), want %+v", err, se, want)
		}
		if took := time.Since(start); took != httpx.ErrorBodyWait {
			t.Fatalf("took %v, want %v", took, httpx.ErrorBodyWait)
		}
	})
}

// refusedGaps runs a client whose relay refuses every upgrade with a 429
// carrying retryAfter (none when "") until it has made n attempts, and
// returns the waits between them and the log lines.
func refusedGaps(t *testing.T, retryAfter string, n int) ([]time.Duration, []string) {
	resp := "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n"
	if retryAfter != "" {
		resp += "Retry-After: " + retryAfter + "\r\n"
	}
	resp += "\r\n"
	var mu sync.Mutex
	var times []time.Time
	dial := derpfake.Pipe(func(_ int, nc net.Conn) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		refuse(nc, resp, false)
	})
	var logs logtest.Recorder
	c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: dial, Logf: logs.Logf})
	defer c.Close()
	for {
		synctest.Wait()
		mu.Lock()
		got := len(times)
		mu.Unlock()
		if got >= n {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	var gaps []time.Duration
	for i := 1; i < n; i++ {
		gaps = append(gaps, times[i].Sub(times[i-1]))
	}
	return gaps, logs.Lines()
}

// DW-16.4: a refusal's Retry-After is a lower bound on the next wait,
// applied after jitter and capped at retryMax: 5 waits exactly 5 s on a
// first failure (backoff 1 s plus up to a quarter); 3600 waits exactly
// retryMax until the jittered backoff reaches it, then the jittered
// backoff; none and 0 leave today's backoff.
func TestP5_DW_16_4_RetryAfter(t *testing.T) {
	within := func(d, lo, hi time.Duration) bool { return d >= lo && d <= hi }
	for _, tc := range []struct {
		retryAfter string
		n          int
		ok         func(i int, gap time.Duration) bool
	}{
		{"5", 2, func(_ int, g time.Duration) bool { return g == 5*time.Second }},
		{"3600", 7, func(i int, g time.Duration) bool {
			if i < 5 { // backoff 1, 2, 4, 8, 16 s plus jitter: below retryMax
				return g == retryMax
			}
			return within(g, retryMax, retryMax*5/4) // backoff 30 s plus jitter (TestP5_DW_16_4_RetryWait pins the max exactly)
		}},
		{"", 3, func(i int, g time.Duration) bool { w := time.Second << i; return within(g, w, w*5/4) }},
		{"0", 3, func(i int, g time.Duration) bool { w := time.Second << i; return within(g, w, w*5/4) }},
		{"x", 2, func(_ int, g time.Duration) bool { return within(g, time.Second, time.Second*5/4) }},
	} {
		t.Run("Retry-After "+cmp.Or(tc.retryAfter, "absent"), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gaps, logs := refusedGaps(t, tc.retryAfter, tc.n)
				for i, g := range gaps {
					if !tc.ok(i, g) {
						t.Fatalf("wait %d is %v (all %v)", i, g, gaps)
					}
				}
				// The logged wait is the one taken.
				if want := fmt.Sprintf("; reconnecting in %v (attempt 1)", gaps[0].Round(time.Millisecond)); !strings.HasSuffix(logs[0], want) {
					t.Fatalf("log %q, want suffix %q", logs[0], want)
				}
			})
		})
	}
}

// A Redial during a wait raised to a Retry-After still cuts it short.
func TestRedialCutsRetryAfterWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := make(chan time.Time, 4)
		dial := derpfake.Pipe(func(_ int, nc net.Conn) {
			attempts <- time.Now()
			refuse(nc, "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nRetry-After: 20\r\n\r\n", false)
		})
		c := newClient(t, Options{Region: region(key.NewNode().Public()), Dial: dial})
		defer c.Close()
		first := <-attempts
		synctest.Wait() // waiting out the Retry-After
		time.Sleep(3 * time.Second)
		c.Redial()
		if took := (<-attempts).Sub(first); took != 3*time.Second {
			t.Fatalf("second attempt after %v, want 3s", took)
		}
	})
}

// DW-16.4: retryWait takes the Retry-After of a wrapped refusal only, as
// max(d, min(RetryAfter, retryMax)): a longer jittered backoff wins.
func TestP5_DW_16_4_RetryWait(t *testing.T) {
	ra := func(d time.Duration, has bool) error {
		return fmt.Errorf("connect: upgrade refused: %w", &httpx.StatusError{Code: 503, RetryAfter: d, HasRetryAfter: has})
	}
	for _, tc := range []struct {
		d    time.Duration
		err  error
		want time.Duration
	}{
		{time.Second, errors.New("EOF"), time.Second},
		{time.Second, ra(7*time.Second, false), time.Second},
		{time.Second, ra(0, true), time.Second},
		{time.Second, ra(7*time.Second, true), 7 * time.Second},
		{10 * time.Second, ra(7*time.Second, true), 10 * time.Second},
		{time.Second, ra(1<<20*time.Second, true), retryMax},
		{35 * time.Second, ra(1<<20*time.Second, true), 35 * time.Second},
	} {
		if got := retryWait(tc.d, tc.err); got != tc.want {
			t.Errorf("retryWait(%v, %v) = %v, want %v", tc.d, tc.err, got, tc.want)
		}
	}
}

// An upgrade request too long for the write buffer fails in
// http.Request.Write itself when the connection is gone: that error is
// returned, not left for Flush.
func TestUpgradeRequestWriteFails(t *testing.T) {
	near, far := net.Pipe()
	far.Close()
	defer near.Close()
	node := region(key.NewNode().Public()).Nodes[0]
	node.HostName = strings.Repeat("a", 8<<10)
	c := &Client{}
	if _, _, err := c.handshake(context.Background(), near, node); err == nil || !strings.HasPrefix(err.Error(), "upgrade request: ") {
		t.Fatalf("err = %v", err)
	}
}
