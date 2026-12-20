// Package fix is the RuleErrDrop fixture: every line marked "bad" must be
// flagged, once, and nothing else.
package fix

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

func f() error            { return nil }
func g() (int, error)     { return 0, nil }
func h() int              { return 0 }
func args(int, int) error { return nil }

type myErr struct{}

func (*myErr) Error() string { return "" }

// concrete returns a type that implements error.
func concrete() *myErr { return nil }

type T struct{ fn func() error }

func (T) M() error { return nil }

// Bad holds the flagged sites.
func Bad(t T, c net.Conn, w io.Writer, gen func() error) {
	f()                         // bad: bare call
	g()                         // bad: bare call, error in a tuple
	concrete()                  // bad: a concrete error type
	defer f()                   // bad: defer
	go f()                      // bad: go
	_ = f()                     // bad: blank
	_, _ = g()                  // bad: blank from a tuple
	n, _ := g()                 // bad: the error position is blank
	_, _ = h(), errors.New("x") // bad: one-to-one, second is an error
	(f)()                       // bad: parenthesised
	t.M()                       // bad: method
	t.fn()                      // bad: func-typed field
	gen()                       // bad: func value
	T.M(t)                      // bad: method expression
	fmt.Fprintf(os.Stdout, "x") // bad: a writer not on the allowlist
	fmt.Fprintln(w, "x")        // bad: an io.Writer
	c.Write(nil)                // bad: net.Conn.Write is not allowlisted
	f()                         /* bad */ // drop:
	// drop: a comment on the line above does not count
	f()         // bad
	_ = args(1, // bad: no reason on either line
		2)
	func() error { return nil }() // bad: a func literal
	_ = n
}

var _ = f() // bad: package-level blank

var x, _ = g() // bad: package-level blank from a tuple

// Good holds sites that pass.
func Good(b *bytes.Buffer, sb *strings.Builder, tw *tabwriter.Writer, bw *bufio.Writer,
	c net.Conn, uc *net.UDPConn, ln net.Listener, hs *http.Server, m map[string]int) {
	var buf bytes.Buffer
	sb.WriteString("")
	rand.Read(nil)
	fmt.Fprintf(b, "x")
	fmt.Fprint(sb, "x")
	fmt.Fprintln(tw, "x") // bad: tabwriter reports a write error once, so a later Flush can return nil
	fmt.Fprintf(bw, "x")
	fmt.Fprintf(&buf, "x")
	c.Close()
	uc.Close()
	ln.Close()
	c.SetDeadline(time.Time{})
	c.SetReadDeadline(time.Time{})
	c.SetWriteDeadline(time.Time{})
	hs.Close()
	h()
	_ = h()
	_ = error(nil)
	_ = len("")
	v, ok := m["k"]
	_, _ = v, ok
	f()         // drop: a reason
	defer f()   // drop: a reason
	_ = args(1, // drop: a reason on the first line
		2)
	_ = args(1,
		2) // drop: a reason on the last line
	var y int
	_ = y
}
