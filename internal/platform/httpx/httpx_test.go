package httpx

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func answer(code int, body io.Reader, retryAfter ...string) *http.Response {
	r := &http.Response{StatusCode: code, Status: strconv.Itoa(code) + " " + http.StatusText(code), Header: http.Header{}}
	if body != nil {
		r.Body = io.NopCloser(body)
	}
	for _, v := range retryAfter {
		r.Header.Add("Retry-After", v)
	}
	return r
}

func statusError(t *testing.T, err error) *StatusError {
	t.Helper()
	var se *StatusError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v (%T), want a *StatusError", err, err)
	}
	return se
}

func TestP5_DW_2_4_CheckStatusWant(t *testing.T) {
	for _, want := range []int{http.StatusOK, http.StatusSwitchingProtocols} {
		if err := CheckStatus(answer(want, strings.NewReader("ignored")), want); err != nil {
			t.Fatalf("CheckStatus(%d, want %d) = %v, want nil", want, want, err)
		}
	}
	// A typed nil would make err != nil true.
	if err := CheckStatus(answer(200, nil), 200); err != nil {
		t.Fatal("want is not an untyped nil")
	}
}

func TestP5_DW_2_4_CheckStatusOtherStatus(t *testing.T) {
	se := statusError(t, CheckStatus(answer(http.StatusForbidden, strings.NewReader("  not allowed\n")), http.StatusOK))
	want := StatusError{Code: 403, Status: "403 Forbidden", Body: "not allowed"}
	if *se != want {
		t.Fatalf("got %+v, want %+v", *se, want)
	}
	if got := se.Error(); got != `server answered "403 Forbidden": "not allowed"` {
		t.Fatalf("Error() = %s", got)
	}
}

// control_test.go builds a 429 with no Body.
func TestP5_DW_2_4_CheckStatusNilBody(t *testing.T) {
	se := statusError(t, CheckStatus(answer(http.StatusTooManyRequests, nil, "3"), http.StatusOK))
	if se.Body != "" || se.Code != 429 || !se.HasRetryAfter || se.RetryAfter != 3*time.Second {
		t.Fatalf("got %+v", *se)
	}
}

func TestP5_DW_2_4_CheckStatusOverCapBody(t *testing.T) {
	body := strings.Repeat("a", MaxErrorBody) + "TAIL"
	r := strings.NewReader(body)
	se := statusError(t, CheckStatus(answer(500, r), http.StatusOK))
	if se.Body != strings.Repeat("a", MaxErrorBody) {
		t.Fatalf("Body has %d bytes, want the first %d", len(se.Body), MaxErrorBody)
	}
	if r.Len() != len("TAIL") {
		t.Fatalf("read past the cap: %d bytes left, want 4", r.Len())
	}
	if MaxErrorBody != 256 {
		t.Fatalf("MaxErrorBody = %d, want 256 (docs/errors-and-logging.md)", MaxErrorBody)
	}
}

// failingReader returns data, then err.
type failingReader struct {
	data string
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.data == "" {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

func TestP5_DW_2_4_CheckStatusReadError(t *testing.T) {
	r := &failingReader{data: " partial page ", err: errors.New("connection reset")}
	se := statusError(t, CheckStatus(answer(502, r), http.StatusOK))
	if se.Body != "partial page" || se.Status != "502 Bad Gateway" {
		t.Fatalf("got %+v, want what was read before the error", *se)
	}
	r = &failingReader{err: errors.New("reset at once")}
	if se := statusError(t, CheckStatus(answer(502, r), http.StatusOK)); se.Body != "" {
		t.Fatalf("Body = %q, want empty", se.Body)
	}
}

func TestP5_DW_2_4_RetryAfter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header []string // nil = absent
		has    bool
		want   time.Duration
	}{
		{"absent", nil, false, 0},
		{"empty", []string{""}, false, 0},
		{"negative", []string{"-3"}, false, 0},
		{"HTTP-date", []string{"Wed, 21 Oct 2026 07:28:00 GMT"}, false, 0},
		{"garbage", []string{"x"}, false, 0},
		{"Atoi overflow", []string{"123456789012345678901234567890"}, false, 0},
		{"fraction", []string{"1.5"}, false, 0},
		{"zero is present", []string{"0"}, true, 0},
		{"seven", []string{"7"}, true, 7 * time.Second},
		{"at the cap", []string{"1048576"}, true, (1 << 20) * time.Second},
		{"saturates", []string{"99999999999"}, true, (1 << 20) * time.Second},
		{"first of two", []string{"2", "9"}, true, 2 * time.Second},
	} {
		se := statusError(t, CheckStatus(answer(http.StatusServiceUnavailable, nil, tc.header...), http.StatusOK))
		if se.HasRetryAfter != tc.has || se.RetryAfter != tc.want {
			t.Errorf("%s: HasRetryAfter %v RetryAfter %v, want %v %v", tc.name, se.HasRetryAfter, se.RetryAfter, tc.has, tc.want)
		}
	}
}

func TestP5_DW_2_4_Error(t *testing.T) {
	for _, tc := range []struct {
		e    StatusError
		want string
	}{
		{StatusError{Code: 404, Status: "404 Not Found", Body: "no such node"}, `server answered "404 Not Found": "no such node"`},
		{StatusError{Code: 500, Status: "500 Internal Server Error"}, `server answered "500 Internal Server Error": ""`},
		{StatusError{Code: 429, Status: "429 Too Many Requests", HasRetryAfter: true}, `server answered "429 Too Many Requests": ""; retry after 0s`},
		{StatusError{Code: 503, Status: "503 Service Unavailable", Body: `say "hi"`, RetryAfter: 7 * time.Second, HasRetryAfter: true},
			`server answered "503 Service Unavailable": "say \"hi\""; retry after 7s`},
		// RetryAfter without HasRetryAfter is not meaningful and not printed.
		{StatusError{Code: 503, Status: "503 Service Unavailable", RetryAfter: time.Second}, `server answered "503 Service Unavailable": ""`},
	} {
		if got := tc.e.Error(); got != tc.want {
			t.Errorf("Error() = %s, want %s", got, tc.want)
		}
	}
}

func TestP5_DW_2_4_BufferedConn(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		// Errors show up as short reads below.
		if _, err := server.Write([]byte("HTTP/1.1 101 Switching Protocols\r\n\r\nearly")); err == nil {
			server.Write([]byte(" late"))
		}
	}()
	br := bufio.NewReader(client)
	if line, err := br.ReadString('\n'); err != nil || line != "HTTP/1.1 101 Switching Protocols\r\n" {
		t.Fatalf("status line %q, %v", line, err)
	}
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	var _ net.Conn = &BufferedConn{} // control uses a pointer, the tests a value
	var c net.Conn = BufferedConn{client, br}
	got := make([]byte, len("early late"))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "early late" {
		t.Fatalf("read %q, %v; want the buffered bytes, then the conn's", got, err)
	}
	// Everything else goes to the embedded Conn.
	if c.LocalAddr() != client.LocalAddr() {
		t.Fatal("LocalAddr not the embedded conn's")
	}
	go io.Copy(io.Discard, server)
	if _, err := c.Write([]byte("to server")); err != nil {
		t.Fatalf("Write: %v", err)
	}
}
