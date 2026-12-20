package wgdevice

import (
	"fmt"
	"strings"
)

// renderFull is allowlisted by name.
func renderFull(privateHex string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privateHex)
	return b.String()
}

// Another func of the same file is not.
func other(privateHex string) { fmt.Printf("%s", privateHex) } // want
