package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func frame(body string) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func TestRequestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := RegisterRequest{NodeKey: nodeKey(1), Hostname: "h"}
	if err := WriteRequest(&buf, RouteRegister, in); err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint32(buf.Bytes()); int(n) != buf.Len()-4 {
		t.Fatalf("length prefix %d, body %d bytes", n, buf.Len()-4)
	}
	req, err := ReadRequest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	var out RegisterRequest
	if err := json.Unmarshal(req.Body, &out); err != nil || req.V != Version || req.Route != RouteRegister || out != in {
		t.Fatalf("got %+v body %+v (%v)", req, out, err)
	}
}

func TestResponseRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteResponse(&buf, RouteMap, nil, ErrNotAuthorized); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "body") {
		t.Fatalf("nil body marshalled: %q", buf.String())
	}
	resp, err := ReadResponse(&buf)
	if err != nil || resp.V != Version || resp.Route != RouteMap || resp.Error != ErrNotAuthorized || resp.Body != nil {
		t.Fatalf("got %+v, %v", resp, err)
	}
}

// failWriter fails every Write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken") }

// countWriter counts Write calls.
type countWriter struct{ n int }

func (c *countWriter) Write(b []byte) (int, error) { c.n++; return len(b), nil }

func TestWriteErrors(t *testing.T) {
	if err := WriteRequest(io.Discard, RouteMap, make(chan int)); err == nil || !strings.Contains(err.Error(), "encoding map envelope") {
		t.Fatalf("unmarshalable body: %v", err)
	}
	if err := WriteRequest(failWriter{}, RouteMap, nil); err == nil || err.Error() != "broken" {
		t.Fatalf("write error: %v", err)
	}
	// One Write per envelope.
	var c countWriter
	if err := WriteResponse(&c, RouteMap, MapResponse{Self: validNode()}, ""); err != nil || c.n != 1 {
		t.Fatalf("%d writes, %v", c.n, err)
	}
}

// Boundary: a request envelope of exactly MaxRequestSize bytes is
// written and read; one byte more is refused on both sides.
func TestRequestSizeLimit(t *testing.T) {
	// {"v":1,"route":"x","body":"<pad>"} with the pad sized to hit the cap.
	overhead := len(`{"v":1,"route":"x","body":""}`)
	pad := strings.Repeat("a", MaxRequestSize-overhead)
	var buf bytes.Buffer
	if err := WriteRequest(&buf, "x", pad); err != nil {
		t.Fatalf("at the cap: %v", err)
	}
	if buf.Len() != 4+MaxRequestSize {
		t.Fatalf("frame is %d bytes", buf.Len())
	}
	if _, err := ReadRequest(&buf); err != nil {
		t.Fatalf("reading at the cap: %v", err)
	}
	if err := WriteRequest(io.Discard, "x", pad+"a"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("over the cap: %v", err)
	}
	// The reader refuses an oversized length before reading any body.
	hdr := binary.BigEndian.AppendUint32(nil, MaxRequestSize+1)
	if _, err := ReadRequest(bytes.NewReader(hdr)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized length: %v", err)
	}
	hdr = binary.BigEndian.AppendUint32(nil, 1<<32-1)
	if _, err := ReadResponse(bytes.NewReader(hdr)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("4 GiB response length: %v", err)
	}
}

// errAfter returns its data and then err.
type errAfter struct {
	data []byte
	err  error
}

func (r *errAfter) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadErrors(t *testing.T) {
	broken := errors.New("broken")
	cases := map[string]struct {
		in   io.Reader
		want error
	}{
		"empty":             {bytes.NewReader(nil), io.EOF},
		"short header":      {bytes.NewReader([]byte{0, 0}), io.ErrUnexpectedEOF},
		"short body":        {bytes.NewReader(frame(`{"v":1}`)[:6]), io.ErrUnexpectedEOF},
		"body read error":   {&errAfter{frame(`{"v":1}`)[:6], broken}, broken},
		"zero length":       {bytes.NewReader(frame("")), ErrMalformed},
		"not json":          {bytes.NewReader(frame("nope")), ErrMalformed},
		"trailing data":     {bytes.NewReader(frame(`{"v":1} {}`)), ErrMalformed},
		"wrong type":        {bytes.NewReader(frame(`{"v":"1"}`)), ErrMalformed},
		"route too long":    {bytes.NewReader(frame(`{"v":1,"route":"` + strings.Repeat("r", MaxRouteLen+1) + `"}`)), ErrMalformed},
		"control char":      {bytes.NewReader(frame(`{"v":1,"route":"a\u0001"}`)), ErrMalformed},
		"invalid body json": {bytes.NewReader(frame(`{"v":1,"route":"a","body":nope}`)), ErrMalformed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadRequest(tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestResponseValidate(t *testing.T) {
	long := strings.Repeat("e", MaxErrorLen+1)
	for _, body := range []string{
		`{"v":1,"route":"` + strings.Repeat("r", MaxRouteLen+1) + `"}`,
		`{"v":1,"route":"map","error":"` + long + `"}`,
	} {
		if _, err := ReadResponse(bytes.NewReader(frame(body))); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%.40s...: %v", body, err)
		}
	}
	if _, err := ReadResponse(bytes.NewReader(frame(`nope`))); !errors.Is(err, ErrMalformed) {
		t.Fatalf("not json: %v", err)
	}
}

func TestServerKeyJSON(t *testing.T) {
	b, err := json.Marshal(ServerKey{})
	if err != nil || string(b) != `{"machine_key":"mkey:`+strings.Repeat("0", 64)+`"}` {
		t.Fatalf("%s, %v", b, err)
	}
}
