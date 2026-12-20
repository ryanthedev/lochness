package connmgr

import (
	_ "golang.org/x/net/ipv4"
	_ "golang.org/x/sys/unix"
	_ "golang.zx2c4.com/wireguard/conn"
	_ "tailscale.com/derp"
	_ "tailscale.com/disco"
	_ "tailscale.com/net/stun"
)
