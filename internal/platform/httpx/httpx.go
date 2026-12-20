package httpx

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// MaxErrorBody is how many bytes of an unexpected answer's body are kept.
const MaxErrorBody = 256

// ErrorBodyWait bounds how long a caller waits for an unexpected answer's
// body before it reports the answer: a server that announces a
// Content-Length and then holds the rest back must not stall the failure.
// The bytes that came in time are kept.
const ErrorBodyWait = 2 * time.Second

// maxRetryAfter caps a parsed Retry-After, in seconds, before it is
// multiplied into a Duration (so it cannot overflow).
const maxRetryAfter = 1 << 20

// StatusError is an answer whose status was not the one wanted.
type StatusError struct {
	Code          int           // resp.StatusCode
	Status        string        // resp.Status, e.g. "503 Service Unavailable"
	Body          string        // at most MaxErrorBody bytes, space-trimmed
	RetryAfter    time.Duration // meaningful only when HasRetryAfter
	HasRetryAfter bool          // the answer carried a delta-seconds Retry-After >= 0
}

func (e *StatusError) Error() string {
	s := fmt.Sprintf("server answered %q: %q", e.Status, e.Body)
	if e.HasRetryAfter {
		s += fmt.Sprintf("; retry after %v", e.RetryAfter)
	}
	return s
}

// CheckStatus returns nil when resp has status want, and otherwise a
// *StatusError. It reads at most MaxErrorBody bytes of the body (none when
// Body is nil) and does not close it. Retry-After is honoured only in its
// delta-seconds form, saturating at 1<<20 s; an absent, negative, HTTP-date
// or malformed value leaves HasRetryAfter false, and what that means is the
// caller's policy.
func CheckStatus(resp *http.Response, want int) error {
	if resp.StatusCode == want {
		return nil
	}
	e := &StatusError{Code: resp.StatusCode, Status: resp.Status}
	if resp.Body != nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxErrorBody)) // drop: keep what was read; the status alone says what failed
		e.Body = string(bytes.TrimSpace(b))
	}
	if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n >= 0 {
		e.RetryAfter, e.HasRetryAfter = time.Duration(min(n, maxRetryAfter))*time.Second, true
	}
	return e
}

// BufferedConn is a net.Conn whose reads go through R, which may already
// hold bytes read from Conn (an HTTP upgrade's bufio.Reader); everything
// else goes to Conn.
type BufferedConn struct {
	net.Conn
	R *bufio.Reader
}

func (c BufferedConn) Read(p []byte) (int, error) { return c.R.Read(p) }
