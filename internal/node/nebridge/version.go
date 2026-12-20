package nebridge

import (
	"cmp"
	"runtime/debug"
)

// readBuildInfo is debug.ReadBuildInfo; tests replace it.
var readBuildInfo = debug.ReadBuildInfo

// Version names the lochness module version and the wireguard-go and
// tailscale.com module versions linked into this binary, "unknown" for
// any that is not, e.g.
// "lochness v0.1.0 wireguard-go v0.0.0-2025... tailscale.com v1.90.0".
func Version() string {
	vers := map[string]string{}
	main := "unknown"
	if bi, ok := readBuildInfo(); ok {
		main = cmp.Or(bi.Main.Version, main)
		for _, m := range bi.Deps {
			v := m.Version
			if m.Replace != nil {
				v = m.Replace.Version // "" for a directory replacement
			}
			vers[m.Path] = v
		}
	}
	or := func(v string) string { return cmp.Or(v, "unknown") }
	return "lochness " + main + " wireguard-go " + or(vers[wireguardModule]) + " tailscale.com " + or(vers[tailscaleModule])
}

const (
	wireguardModule = "golang.zx2c4.com/wireguard"
	tailscaleModule = "tailscale.com"
)
