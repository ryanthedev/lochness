package staticpeers

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	"github.com/ryanthedev/lochness/internal/node/core"
)

var keyB = keys.NodePublicFromRaw32([32]byte{0xb})

func validJSON() string {
	return `{
  "addresses": ["100.64.0.1/32", "fd7a::1/128"],
  "listen_port": 41641,
  "peers": [
    {"node_key": "` + keyB.String() + `", "allowed_ips": ["100.64.0.2/32"],
     "endpoints": ["192.0.2.2:41641", "[2001:db8::2]:41641"]},
    {"node_key": "nodekey:0c00000000000000000000000000000000000000000000000000000000000000", "allowed_ips": ["100.64.0.3/32"]}
  ]
}`
}

func fsWith(content string) fs.FS {
	return fstest.MapFS{"peers.json": {Data: []byte(content)}}
}

func TestLoad(t *testing.T) {
	d, err := Load(fsWith(validJSON()), "peers.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.ListenPort != 41641 || len(d.Addresses) != 2 || d.Addresses[1] != netip.MustParsePrefix("fd7a::1/128") {
		t.Fatalf("Load = %+v", d)
	}
	b := d.Peers[0]
	if len(d.Peers) != 2 || b.NodeKey != keyB || b.AllowedIPs[0] != netip.MustParsePrefix("100.64.0.2/32") ||
		b.Endpoints[0] != netip.MustParseAddrPort("192.0.2.2:41641") || len(b.Endpoints) != 2 {
		t.Fatalf("peers = %+v", d.Peers)
	}
	if len(d.Peers[1].Endpoints) != 0 {
		t.Fatalf("peer without endpoints got %v", d.Peers[1].Endpoints)
	}
}

func TestLoadEmptyObject(t *testing.T) {
	d, err := Load(fsWith(`{}`), "peers.json", nil)
	if err != nil || len(d.Addresses)+len(d.Peers) != 0 || d.ListenPort != 0 {
		t.Fatalf("Load({}) = %+v, %v", d, err)
	}
}

func TestLoadRefuses(t *testing.T) {
	cases := map[string]string{
		"not JSON":        `nope`,
		"unknown field":   `{"adress": []}`,
		"trailing data":   `{} {}`,
		"bad prefix":      `{"addresses": ["100.64.0.1"]}`,
		"empty prefix":    `{"addresses": [""]}`,
		"bad key":         `{"peers": [{"node_key": "mkey:00"}]}`,
		"missing key":     `{"peers": [{"allowed_ips": ["100.64.0.2/32"]}]}`,
		"duplicate peer":  `{"peers": [{"node_key": "` + keyB.String() + `"}, {"node_key": "` + keyB.String() + `"}]}`,
		"port overflow":   `{"listen_port": 70000}`,
		"endpoint port 0": `{"peers": [{"node_key": "` + keyB.String() + `", "endpoints": ["192.0.2.2:0"]}]}`,
		"too large":       `{"addresses": []}` + strings.Repeat(" ", MaxFileSize),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(fsWith(content), "peers.json", nil)
			if err == nil || !strings.HasPrefix(err.Error(), "staticpeers: ") {
				t.Fatalf("Load = %v, want an error", err)
			}
		})
	}
	if _, err := Load(fsWith(`{}`), "missing.json", nil); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := Load(failFS{}, "peers.json", nil); err == nil || !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("read failure: %v", err)
	}
}

// Exactly MaxFileSize bytes is still accepted.
func TestLoadAtSizeLimit(t *testing.T) {
	content := `{}` + strings.Repeat(" ", MaxFileSize-2)
	if _, err := Load(fsWith(content), "peers.json", nil); err != nil {
		t.Fatalf("file of exactly MaxFileSize bytes: %v", err)
	}
}

type failFS struct{}

func (failFS) Open(string) (fs.File, error) { return failFile{}, nil }

type failFile struct{}

func (failFile) Stat() (fs.FileInfo, error) { return nil, errors.New("no stat") }
func (failFile) Read([]byte) (int, error)   { return 0, errors.New("disk on fire") }
func (failFile) Close() error               { return nil }

type recordApplier struct {
	got []core.Desired
	err error
}

func (r *recordApplier) Apply(_ context.Context, d core.Desired) error {
	r.got = append(r.got, d)
	return r.err
}

func TestApply(t *testing.T) {
	a := &recordApplier{}
	if err := Apply(context.Background(), fsWith(validJSON()), "peers.json", a, nil); err != nil {
		t.Fatal(err)
	}
	if len(a.got) != 1 || len(a.got[0].Peers) != 2 {
		t.Fatalf("applied %+v", a.got)
	}
	a.err = errors.New("apply failed")
	if err := Apply(context.Background(), fsWith(validJSON()), "peers.json", a, nil); !errors.Is(err, a.err) {
		t.Fatalf("Apply = %v, want the applier's error", err)
	}
	if err := Apply(context.Background(), fsWith(`nope`), "peers.json", a, nil); err == nil || len(a.got) != 2 {
		t.Fatalf("Apply of a bad file = %v after %d applies, want an error and no apply", err, len(a.got))
	}
}

// logged collects log lines.
type logged []string

func (l *logged) logf(format string, args ...any) { *l = append(*l, fmt.Sprintf(format, args...)) }

func TestP3_DW_8_6_EndpointlessPeersWarned(t *testing.T) {
	keyC := keys.NodePublicFromRaw32([32]byte{0xc})
	content := `{"peers": [
    {"node_key": "` + keyB.String() + `", "allowed_ips": ["100.64.0.2/32"]},
    {"node_key": "` + keyC.String() + `", "allowed_ips": ["100.64.0.3/32"], "endpoints": []},
    {"node_key": "nodekey:0d00000000000000000000000000000000000000000000000000000000000000", "endpoints": ["192.0.2.4:41641"]}
  ]}`
	var l logged
	d, err := Load(fsWith(content), "peers.json", l.logf)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Peers) != 3 || d.Peers[0].NodeKey != keyB || d.Peers[1].NodeKey != keyC {
		t.Fatalf("peers = %+v, want all three kept", d.Peers)
	}
	want := []string{
		"staticpeers: peers.json: peer " + keyB.String() + ": no endpoints; it can never be reached (static peers have no disco key)",
		"staticpeers: peers.json: peer " + keyC.String() + ": no endpoints; it can never be reached (static peers have no disco key)",
	}
	if !slices.Equal(l, want) {
		t.Fatalf("logged %q, want %q", l, want)
	}
}

func TestP3_DW_8_6_AllPeersWithEndpointsLogNothing(t *testing.T) {
	content := `{"peers": [{"node_key": "` + keyB.String() + `", "endpoints": ["192.0.2.2:41641"]},
    {"node_key": "nodekey:0c00000000000000000000000000000000000000000000000000000000000000", "endpoints": ["192.0.2.3:41641"]}]}`
	var l logged
	if _, err := Load(fsWith(content), "peers.json", l.logf); err != nil || len(l) != 0 {
		t.Fatalf("Load = %v, logged %q, want nothing", err, l)
	}
}

// Every peer without endpoints still loads; each is warned about once, also
// through Apply, and a refused file warns about nothing.
func TestP3_DW_8_6_AllEndpointlessThroughApply(t *testing.T) {
	content := `{"peers": [{"node_key": "` + keyB.String() + `"},
    {"node_key": "nodekey:0c00000000000000000000000000000000000000000000000000000000000000"}]}`
	var l logged
	a := &recordApplier{}
	if err := Apply(context.Background(), fstest.MapFS{"lab/peers.json": {Data: []byte(content)}}, "lab/peers.json", a, l.logf); err != nil {
		t.Fatal(err)
	}
	if len(a.got) != 1 || len(a.got[0].Peers) != 2 || len(l) != 2 || !strings.HasPrefix(l[0], "staticpeers: lab/peers.json: peer "+keyB.String()+": ") {
		t.Fatalf("applied %+v, logged %q", a.got, l)
	}
	l = nil
	bad := `{"peers": [{"node_key": "` + keyB.String() + `"}, {"node_key": "` + keyB.String() + `"}]}`
	if _, err := Load(fsWith(bad), "peers.json", l.logf); err == nil || len(l) != 0 {
		t.Fatalf("refused file: %v, logged %q", err, l)
	}
}
