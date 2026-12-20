package core

import (
	"fmt"

	"github.com/ryanthedev/lochness/internal/kernel/redact"
)

// String formats p for logs and errors with the auth key masked: %v, %+v,
// %s and %#v print AuthKey:[redacted] (AuthKey: when there is none), never
// the key, and ServerURL without any user info (redact.URL).
func (p Prefs) String() string {
	mask := ""
	if p.AuthKey != "" {
		mask = "[redacted]"
	}
	ca := pemSize(p.TLSCA)
	switch {
	case p.SystemRoots && p.TLSCA != nil: // refused by Up, but shown as given
		ca = "system+" + ca
	case p.SystemRoots:
		ca = "system"
	}
	exit := "stored"
	if p.ExitNode != nil {
		exit = fmt.Sprintf("%q", *p.ExitNode)
	}
	users := "stored"
	if p.SSHUsers != nil {
		users = fmt.Sprint(p.SSHUsers)
	}
	return fmt.Sprintf("{ServerURL:%q ServerKey:%v AuthKey:%s Hostname:%q ForceReauth:%t TLSCA:%s AdvertiseRoutes:%v AcceptRoutes:%s SNATSubnetRoutes:%s AdvertiseExitNode:%s ExitNode:%s ExitNodeAllowLAN:%s SSH:%s SSHUsers:%s SSHAllowRoot:%s SSHAllowSFTP:%s}",
		redact.URL(p.ServerURL), p.ServerKey, mask, p.Hostname, p.ForceReauth, ca, p.AdvertiseRoutes, optBool(p.AcceptRoutes), optBool(p.SNATSubnetRoutes),
		optBool(p.AdvertiseExitNode), exit, optBool(p.ExitNodeAllowLAN), optBool(p.SSH), users, optBool(p.SSHAllowRoot), optBool(p.SSHAllowSFTP))
}

// optBool shows an optional choice: "stored" for nil.
func optBool(b *bool) string {
	if b == nil {
		return "stored"
	}
	return fmt.Sprint(*b)
}

// GoString keeps %#v from printing the auth key.
func (p Prefs) GoString() string { return "core.Prefs" + p.String() }

// pemSize shows a CA by its size only (a CA is no secret, but a PEM in a
// log line is many lines of noise): "none" for nil, else "N bytes".
func pemSize(pem []byte) string {
	if pem == nil {
		return "none"
	}
	return fmt.Sprintf("%d bytes", len(pem))
}
