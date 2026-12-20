package wire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
)

// The control channel. A node fetches the server key with GET KeyPath and
// then makes one call per connection: POST ControlPath with
// "Upgrade: UpgradeProtocol", "Connection: Upgrade" and the base64 Noise
// msg1 in HandshakeHeader. The server answers 101 and the Noise msg2;
// inside the Noise transport the node sends exactly one Request envelope
// and the server answers with one Response envelope that echoes its
// Route. A map request with Stream set is answered by a stream of
// Response envelopes on the same connection: the netmap whenever it
// changes and, in between, keepalives (a MapResponse with only KeepAlive
// set), until either side closes it. Every envelope is a 4-byte big-endian length followed by that
// many bytes of JSON.
const (
	Version         = 1
	KeyPath         = "/key"
	ControlPath     = "/control"
	UpgradeProtocol = "lochness-control/1"
	HandshakeHeader = "Lochness-Handshake"
	NoisePrologue   = "lochness control v1"

	RouteRegister  = "register"  // body RegisterRequest, answer RegisterResponse
	RouteMap       = "map"       // body MapRequest, answer MapResponse
	RouteTelemetry = "telemetry" // body TelemetryRequest, answer TelemetryResponse

	// ErrNotAuthorized is the Response.Error of a call the server core
	// refuses as not authorized. The response then has no body.
	ErrNotAuthorized = "not authorized"
	// ErrStreamLimit is the Response.Error of a map stream refused because
	// the server holds its maximum number of streams. It is retryable;
	// register and non-streaming map calls are never refused by this cap.
	ErrStreamLimit = "stream limit"

	MaxRequestSize  = 4 << 20  // bytes of request envelope JSON
	MaxResponseSize = 64 << 20 // bytes of response envelope JSON
	MaxRouteLen     = 64       // bytes
)

var (
	// ErrTooLarge: an envelope's length is above the cap for its kind.
	ErrTooLarge = errors.New("wire: envelope too large")
	// ErrMalformed: an envelope is not valid JSON of its kind or breaks
	// its field limits.
	ErrMalformed = errors.New("wire: malformed envelope")
)

// Request is the one envelope a node sends inside a control connection.
type Request struct {
	V     int             `json:"v"`
	Route string          `json:"route"`
	Body  json.RawMessage `json:"body,omitempty"`
}

// Response is the server's answer to a Request. Error is set when the
// server refused or failed the call; Body is then empty.
type Response struct {
	V     int             `json:"v"`
	Route string          `json:"route"`
	Body  json.RawMessage `json:"body,omitempty"`
	Error string          `json:"error,omitempty"`
}

// ServerKey is the body of GET KeyPath.
type ServerKey struct {
	MachineKey keys.MachinePublic `json:"machine_key"`
}

// Validate checks the field limits of a request envelope. The version is
// not checked here, so that the server can answer a mismatch precisely.
func (r Request) Validate() error {
	return checkText("route", r.Route, MaxRouteLen)
}

// Validate checks the field limits of a response envelope.
func (r Response) Validate() error {
	if err := checkText("route", r.Route, MaxRouteLen); err != nil {
		return err
	}
	return checkText("error", r.Error, MaxErrorLen)
}

// envelope is what the Write functions marshal: Body is marshalled in the
// same call, so a body that cannot be marshalled fails there.
type envelope struct {
	V     int    `json:"v"`
	Route string `json:"route"`
	Body  any    `json:"body,omitempty"`
	Error string `json:"error,omitempty"`
}

// WriteRequest writes a request envelope for route with body (marshalled
// as JSON) in a single Write.
func WriteRequest(w io.Writer, route string, body any) error {
	return writeFrame(w, MaxRequestSize, route, envelope{V: Version, Route: route, Body: body})
}

// WriteResponse writes a response envelope in a single Write. A nil body
// is left out; errText is the Error field.
func WriteResponse(w io.Writer, route string, body any, errText string) error {
	return writeFrame(w, MaxResponseSize, route, envelope{V: Version, Route: route, Body: body, Error: errText})
}

// writeFrame marshals v and writes it as one frame of at most max bytes
// of JSON; what names it in an encoding error.
func writeFrame(w io.Writer, max int, what string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("wire: encoding %s envelope: %w", what, err)
	}
	if len(b) > max {
		return fmt.Errorf("%w: %d bytes, at most %d allowed", ErrTooLarge, len(b), max)
	}
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b)))
	_, err = w.Write(append(frame, b...))
	return err
}

// ReadRequest reads one request envelope (at most MaxRequestSize bytes of
// JSON) and checks its field limits. I/O errors are returned as they are
// (io.EOF before any byte, io.ErrUnexpectedEOF inside the envelope); a
// length above the cap matches ErrTooLarge and anything else ErrMalformed.
func ReadRequest(r io.Reader) (Request, error) {
	var req Request
	err := readFrame(r, MaxRequestSize, &req, func() error { return req.Validate() })
	return req, err
}

// ReadResponse is ReadRequest for a response envelope (at most
// MaxResponseSize bytes).
func ReadResponse(r io.Reader) (Response, error) {
	var resp Response
	err := readFrame(r, MaxResponseSize, &resp, func() error { return resp.Validate() })
	return resp, err
}

// readFrame reads one envelope into v and runs validate on it. The length
// is checked before the body is read, and the body is read through a
// LimitReader, so memory grows only with the bytes that actually arrive.
func readFrame(r io.Reader, max int, v any, validate func() error) error {
	n, err := readLength(r, max)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil {
		return err
	}
	if len(b) < n {
		return io.ErrUnexpectedEOF
	}
	return decodeFrame(b, v, validate)
}

// readLength reads an envelope's length, refused (ErrTooLarge) above max.
func readLength(r io.Reader, max int) (int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int64(binary.BigEndian.Uint32(hdr[:]))
	if n > int64(max) {
		return 0, fmt.Errorf("%w: %d bytes, at most %d allowed", ErrTooLarge, n, max)
	}
	return int(n), nil
}

// decodeFrame unmarshals an envelope's body b into v and runs validate
// on it (ErrMalformed).
func decodeFrame(b []byte, v any, validate func() error) error {
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return nil
}
