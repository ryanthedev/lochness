package staticpeers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"

	"github.com/ryanthedev/lochness/internal/kernel/keys"
	lf "github.com/ryanthedev/lochness/internal/kernel/logf"
	"github.com/ryanthedev/lochness/internal/kernel/strictjson"
	"github.com/ryanthedev/lochness/internal/node/core"
)

// MaxFileSize bounds a static peer file; anything larger is refused.
const MaxFileSize = 1 << 20

// file is the JSON form of a static peer file:
//
//	{
//	  "addresses":   ["100.64.0.1/32"],
//	  "listen_port": 41641,
//	  "peers": [{
//	    "node_key":    "nodekey:<64 hex digits>",
//	    "allowed_ips": ["100.64.0.2/32"],
//	    "endpoints":   ["192.0.2.2:41641"]
//	  }]
//	}
//
// listen_port 0 or absent means any free port. The first endpoint is the
// one WireGuard dials.
type file struct {
	Addresses  []netip.Prefix `json:"addresses"`
	ListenPort uint16         `json:"listen_port"`
	Peers      []struct {
		NodeKey    keys.NodePublic  `json:"node_key"`
		AllowedIPs []netip.Prefix   `json:"allowed_ips"`
		Endpoints  []netip.AddrPort `json:"endpoints"`
	} `json:"peers"`
}

// Applier is the use case a static peer file drives (core.Reconciler).
type Applier interface {
	Apply(ctx context.Context, d core.Desired) error
}

// Load reads and checks the static peer file name in fsys. Unknown fields,
// trailing data, a file over MaxFileSize and a state core.Desired.Validate
// refuses are errors. A peer with no endpoints (the field absent or
// empty) is kept, with one warning on logf (nil = discard) naming the
// file and the peer: static peers have no disco key and connmgr accepts
// only listed sources, so such a peer can never be reached, but a
// half-written lab file stays usable.
func Load(fsys fs.FS, name string, logf lf.Func) (core.Desired, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return core.Desired{}, fmt.Errorf("staticpeers: %w", err)
	}
	defer f.Close() // drop: opened read-only: a Close error cannot lose data
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return core.Desired{}, fmt.Errorf("staticpeers: %s: %w", name, err)
	}
	if len(data) > MaxFileSize {
		return core.Desired{}, fmt.Errorf("staticpeers: %s is larger than %d bytes", name, MaxFileSize)
	}
	var v file
	if err := strictjson.Decode(data, &v); errors.Is(err, strictjson.ErrTrailing) {
		return core.Desired{}, fmt.Errorf("staticpeers: %s: trailing data after the JSON object", name)
	} else if err != nil {
		return core.Desired{}, fmt.Errorf("staticpeers: %s: %w", name, err)
	}
	d := core.Desired{Addresses: v.Addresses, ListenPort: v.ListenPort}
	for _, p := range v.Peers {
		d.Peers = append(d.Peers, core.PeerConfig{NodeKey: p.NodeKey, AllowedIPs: p.AllowedIPs, Endpoints: p.Endpoints})
	}
	if err := d.Validate(); err != nil {
		return core.Desired{}, fmt.Errorf("staticpeers: %s: %w", name, err)
	}
	logf = lf.Or(logf)
	for _, p := range d.Peers {
		if len(p.Endpoints) == 0 {
			logf("staticpeers: %s: peer %s: no endpoints; it can never be reached (static peers have no disco key)", name, p.NodeKey)
		}
	}
	return d, nil
}

// Apply loads the file (warnings on logf, as Load) and hands it to a.
func Apply(ctx context.Context, fsys fs.FS, name string, a Applier, logf lf.Func) error {
	d, err := Load(fsys, name, logf)
	if err != nil {
		return err
	}
	return a.Apply(ctx, d)
}
