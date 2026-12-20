package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// hostKey is a valid host key of type typ: the SSH string typ, then
// body as the key material.
func hostKey(typ string, body []byte) string {
	blob := append(binary.BigEndian.AppendUint32(nil, uint32(len(typ))), typ...)
	return typ + " " + base64.StdEncoding.EncodeToString(append(blob, body...))
}

func ed25519Key(b byte) string {
	return hostKey("ssh-ed25519", append([]byte{0, 0, 0, 32, b}, make([]byte, 31)...))
}

// DW-2.4: host keys are "TYPE BASE64" lines, at most four, at most 1 KiB
// each, with a known type whose blob agrees, and nothing that would
// break or extend a known_hosts line.
func TestP8_DW_2_4_HostKeys(t *testing.T) {
	good := [][]string{
		nil,
		{ed25519Key(1)},
		{ed25519Key(1), ed25519Key(2), hostKey("ecdsa-sha2-nistp256", []byte("pt")), hostKey("ssh-rsa", []byte("n"))},
		{hostKey("ecdsa-sha2-nistp384", []byte{1}), hostKey("ecdsa-sha2-nistp521", []byte{1})},
	}
	for _, ks := range good {
		if err := CheckSSHHostKeys(ks); err != nil {
			t.Errorf("%q: %v", ks, err)
		}
	}
	k := ed25519Key(1)
	b64 := strings.TrimPrefix(k, "ssh-ed25519 ")
	long := hostKey("ssh-rsa", make([]byte, MaxSSHHostKeyLen)) // base64 of over 1 KiB
	atLimit := hostKey("ssh-rsa", make([]byte, (MaxSSHHostKeyLen-len("ssh-rsa "))/4*3-4-len("ssh-rsa")))
	if len(atLimit) > MaxSSHHostKeyLen || len(atLimit) < MaxSSHHostKeyLen-4 {
		t.Fatalf("atLimit is %d bytes", len(atLimit))
	}
	if err := CheckSSHHostKeys([]string{atLimit}); err != nil {
		t.Fatalf("a key of %d bytes: %v", len(atLimit), err)
	}
	bad := map[string][]string{
		"five keys":         {ed25519Key(1), ed25519Key(2), ed25519Key(3), ed25519Key(4), ed25519Key(5)},
		"repeated":          {k, k},
		"empty":             {""},
		"too long":          {long},
		"no space":          {"ssh-ed25519" + b64},
		"unknown type":      {"ssh-dss " + b64},
		"options first":     {`from="*" ` + k},
		"marker":            {"@cert-authority " + k},
		"comment":           {k + " root@host"},
		"two spaces":        {"ssh-ed25519  " + b64},
		"trailing newline":  {k + "\n"},
		"CR inside":         {k[:20] + "\r" + k[20:]},
		"LF inside":         {k[:20] + "\n" + k[20:]},
		"tab":               {"ssh-ed25519\t" + b64},
		"non-ASCII":         {k + "é"},
		"NUL":               {k + "\x00"},
		"not base64":        {"ssh-ed25519 !!!!"},
		"unpadded":          {strings.TrimSuffix(hostKey("ssh-rsa", []byte("nn")), "==")},
		"type mismatch":     {"ssh-rsa " + b64},
		"short blob":        {"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{0, 0})},
		"blob length lies":  {"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 200, 's'})},
		"type only":         {hostKey("ssh-ed25519", nil)},
		"blob type prefix":  {"ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 11}, "ssh-ed2551x"...))},
		"good then bad one": {k, "ssh-ed25519 x"},
	}
	for name, ks := range bad {
		err := CheckSSHHostKeys(ks)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		// Errors never quote key text (known_hosts content is the peer's).
		if strings.Contains(err.Error(), b64[:16]) {
			t.Errorf("%s: error quotes the key: %v", name, err)
		}
	}
	if err := CheckSSHHostKeys([]string{k, k}); err == nil || !strings.Contains(err.Error(), "SSH host key 1 repeats key 0") {
		t.Errorf("repeat error: %v", err)
	}
}

// DW-2.4: MapRequest and Node carry host keys, checked by Validate; a
// map response's peers carry them too.
func TestP8_DW_2_4_HostKeysOnTheWire(t *testing.T) {
	keys := []string{ed25519Key(1)}
	req := MapRequest{NodeKey: nodeKey(1), SSHHostKeys: keys}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	req.SSHHostKeys = []string{"ssh-ed25519 x"}
	if err := req.Validate(); err == nil || !strings.HasPrefix(err.Error(), "wire: map: SSH host key 0:") {
		t.Fatalf("bad host key in a map request: %v", err)
	}
	n := validNode()
	n.SSHHostKeys = keys
	r := MapResponse{Self: validNode(), Peers: []Node{n}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r) // drop: a MapResponse always marshals
	var out MapResponse
	if err := json.Unmarshal(b, &out); err != nil || !slices.Equal(out.Peers[0].SSHHostKeys, keys) || out.Self.SSHHostKeys != nil {
		t.Fatalf("round trip %+v, %v", out, err)
	}
	r.Peers[0].SSHHostKeys = []string{keys[0], keys[0]}
	if err := r.Validate(); err == nil {
		t.Fatal("a peer with a repeated host key accepted")
	}
}

// DW-2.2: grants name a positive peer ID once, with 1 to MaxSSHUsers
// distinct valid users, MaxNetmapSSHUsers in all; a keepalive carries
// none.
func TestP8_DW_2_2_GrantsValidate(t *testing.T) {
	base := MapResponse{Self: validNode()}
	ok := base
	ok.SSH = []SSHGrant{{PeerID: 2, Users: []string{"alice", "Bob.Smith", "_svc", "u-1", "x9"}, SFTP: true}, {PeerID: 3, Users: []string{"root"}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	users := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("u%d", i)
		}
		return out
	}
	full := base
	for i := range MaxNetmapSSHUsers / MaxSSHUsers {
		full.SSH = append(full.SSH, SSHGrant{PeerID: int64(i + 1), Users: users(MaxSSHUsers)})
	}
	if err := full.Validate(); err != nil {
		t.Fatalf("grants at the netmap's user budget: %v", err)
	}
	over := full
	over.SSH = append(slices.Clone(full.SSH), SSHGrant{PeerID: 1 << 40, Users: []string{"a"}})
	tooMany := base
	tooMany.SSH = make([]SSHGrant, MaxPeers+1)
	for name, gs := range map[string][]SSHGrant{
		"zero peer":      {{Users: []string{"a"}}},
		"negative peer":  {{PeerID: -1, Users: []string{"a"}}},
		"no users":       {{PeerID: 2}},
		"too many users": {{PeerID: 2, Users: users(MaxSSHUsers + 1)}},
		"bad user":       {{PeerID: 2, Users: []string{"a", "*"}}},
		"repeated user":  {{PeerID: 2, Users: []string{"a", "a"}}},
		"repeated peer":  {{PeerID: 2, Users: []string{"a"}}, {PeerID: 2, Users: []string{"b"}}},
		"over budget":    over.SSH,
		"too many":       tooMany.SSH,
	} {
		r := base
		r.SSH = gs
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (MapResponse{KeepAlive: true, SSH: ok.SSH}).Validate(); err == nil {
		t.Error("a keepalive with grants accepted")
	}
}

// User names are explicit local names: no patterns, no option or path
// look-alikes, nothing a shell or argv would read differently.
func TestP8_CheckSSHUser(t *testing.T) {
	for _, u := range []string{"a", "root", "Bob.Smith", "_www", "user-1", "u_2", "a.", "1a", "Jo.Doe2@example.com", "a@b", strings.Repeat("x", MaxSSHUserLen)} {
		if err := CheckSSHUser(u); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	for _, u := range []string{"", strings.Repeat("x", MaxSSHUserLen+1), "*", "=", "a=b", "-a", ".a", "..", "a/b", "/", "a b", " a",
		"a\n", "a\x00", "é", "1000", "0", "a*", "@a", "@", "a:b", "a$"} {
		if err := CheckSSHUser(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

// DW-2.5: an older node's map request (no ssh_host_keys) still decodes
// and validates, and a newer node's request decodes in an older server,
// whose MapRequest lacks the field (plain json.Unmarshal: unknown fields
// are ignored).
func TestP8_DW_2_5_OldNodeInterop(t *testing.T) {
	var req MapRequest
	old := `{"node_key":"` + nodeKey(1).String() + `","endpoints":["192.0.2.1:41641"]}`
	if err := json.Unmarshal([]byte(old), &req); err != nil || req.SSHHostKeys != nil || req.Validate() != nil {
		t.Fatalf("an older node's request: %+v, %v", req, err)
	}
	type oldMapRequest struct { // MapRequest before plan 8
		NodeKey   json.RawMessage `json:"node_key"`
		Endpoints []string        `json:"endpoints,omitempty"`
	}
	var buf bytes.Buffer
	if err := WriteRequest(&buf, RouteMap, MapRequest{NodeKey: nodeKey(1), SSHHostKeys: []string{ed25519Key(1)}}); err != nil {
		t.Fatal(err)
	}
	r, err := ReadRequest(&buf)
	if err != nil {
		t.Fatal(err)
	}
	var o oldMapRequest
	if err := json.Unmarshal(r.Body, &o); err != nil || o.NodeKey == nil {
		t.Fatalf("an older server decoding a newer request: %+v, %v", o, err)
	}
	// Without host keys the field is left out.
	b, _ := json.Marshal(MapRequest{NodeKey: nodeKey(1)}) // drop: always marshals
	if strings.Contains(string(b), "ssh_host_keys") {
		t.Fatalf("empty host keys marshalled: %s", b)
	}
}

// DW-2.5: an older server's netmap (no ssh, no host keys) decodes with
// no grants, and a newer server's netmap decodes in an older node, whose
// MapResponse and Node lack the fields.
func TestP8_DW_2_5_OldServerInterop(t *testing.T) {
	plain := MapResponse{Self: validNode(), Peers: []Node{validNode()}}
	b, _ := json.Marshal(plain) // drop: always marshals
	if s := string(b); strings.Contains(s, `"ssh`) {
		t.Fatalf("a netmap without grants or keys names them: %s", s)
	}
	var got MapResponse
	if err := json.Unmarshal(b, &got); err != nil || got.SSH != nil || got.Peers[0].SSHHostKeys != nil || got.Validate() != nil {
		t.Fatalf("an older server's netmap: %+v, %v", got, err)
	}

	type oldNode struct {
		ID   uint64 `json:"id"`
		Name string `json:"name"`
	}
	type oldMapResponse struct { // MapResponse before plan 8
		Self  oldNode   `json:"self"`
		Peers []oldNode `json:"peers"`
	}
	peer := validNode()
	peer.ID, peer.SSHHostKeys = 2, []string{ed25519Key(2)}
	nm := MapResponse{Self: validNode(), Peers: []Node{peer}, SSH: []SSHGrant{{PeerID: 2, Users: []string{"alice"}, SFTP: true}}}
	var buf bytes.Buffer
	if err := WriteResponse(&buf, RouteMap, nm, ""); err != nil {
		t.Fatal(err)
	}
	r, err := ReadResponse(&buf)
	if err != nil {
		t.Fatal(err)
	}
	var o oldMapResponse
	if err := json.Unmarshal(r.Body, &o); err != nil || o.Self.ID != 1 || len(o.Peers) != 1 || o.Peers[0].ID != 2 {
		t.Fatalf("an older node decoding a newer netmap: %+v, %v", o, err)
	}
	var full MapResponse
	if err := json.Unmarshal(r.Body, &full); err != nil || full.Validate() != nil || len(full.SSH) != 1 || full.SSH[0].PeerID != 2 ||
		!full.SSH[0].SFTP || !slices.Equal(full.Peers[0].SSHHostKeys, peer.SSHHostKeys) {
		t.Fatalf("a newer node decoding it: %+v, %v", full, err)
	}
}
