//go:build ios

package fix

// static int one(void) { return 1; }
import "C"

func init() {
	_ = C.one()
	f() // bad: a cgo file built for ios only
}
