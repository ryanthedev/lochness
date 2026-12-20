package wire

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
)

// FuzzReadRequest (DW-6.5) feeds arbitrary bytes to the request-envelope
// decoder the server runs on every control connection: it must never
// panic, and anything it accepts must pass Validate and re-encode.
func FuzzReadRequest(f *testing.F) {
	var ok bytes.Buffer
	WriteRequest(&ok, RouteRegister, RegisterRequest{NodeKey: nodeKey(1)})
	for _, s := range [][]byte{ok.Bytes(), frame(""), frame("{}"), frame(`{"v":1,"route":"map","body":{}}`), {0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		req, err := ReadRequest(bytes.NewReader(b))
		if err != nil {
			return
		}
		if err := req.Validate(); err != nil {
			t.Fatalf("accepted an invalid request: %v", err)
		}
		if err := WriteRequest(&bytes.Buffer{}, req.Route, req.Body); err != nil {
			t.Fatalf("accepted request does not re-encode: %v", err)
		}
	})
}

// FuzzDecodeMessages (DW-6.5) decodes arbitrary JSON as every control
// message body and validates it, as httpapi (requests) and the control
// adapter (responses) do: no input may panic.
func FuzzDecodeMessages(f *testing.F) {
	for _, v := range []any{
		RegisterRequest{NodeKey: nodeKey(1), Hostname: "h", AuthKey: "k"},
		RegisterResponse{NodeID: 1, Addresses: []netip.Prefix{pfx}, Authorized: true},
		MapRequest{NodeKey: nodeKey(1), Endpoints: []netip.AddrPort{ep}, HomeDERP: 900},
		MapResponse{Self: validNode(), Peers: []Node{validNode()}},
		MapResponse{Self: validNode(), DERPMap: validDERPMap()},
	} {
		b, _ := json.Marshal(v)
		f.Add(b)
	}
	f.Add([]byte(`{"node_key":"nodekey:zz"}`))
	f.Add([]byte(`{"self":{"addresses":["x"]},"peers":[{}]}`))
	f.Add([]byte(`{"derp_map":{"regions":{"-1":{"nodes":[{}]},"x":{}}},"keep_alive":true}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, v := range []interface{ Validate() error }{
			&RegisterRequest{}, &RegisterResponse{}, &MapRequest{}, &MapResponse{},
		} {
			if json.Unmarshal(b, v) == nil {
				v.Validate()
			}
		}
	})
}
