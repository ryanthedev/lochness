package fix

import (
	"bytes"
	"fmt"

	"example.com/fix/sub"
)

func gf[T any]() error { return nil }

// tp calls a func returning a type parameter constrained by error.
func tp[E error](get func() E) {
	get() // bad: a type parameter constrained by error
}

// closer is a user type whose Close and Write look like allowlisted
// ones: the allowlist is by type, so its calls are still flagged.
type closer struct{}

func (closer) Close() error              { return nil }
func (closer) Write([]byte) (int, error) { return 0, nil }
func (closer) SetDeadline(int) error     { return nil }

// Buf is a package variable of an allowlisted writer type.
var Buf bytes.Buffer

func generics(c closer) {
	gf[int]()            // bad: an instantiated generic func
	sub.G[int, string]() // bad: an instantiated generic func of another package
	c.Close()            // bad: not a network connection
	c.Write(nil)         // bad: not a bytes.Buffer
	c.SetDeadline(0)     // bad: not a net.Conn
	fmt.Fprintf(&Buf, "x")
	fmt.Fprintf(c, "x") // bad: a writer off the allowlist
}
