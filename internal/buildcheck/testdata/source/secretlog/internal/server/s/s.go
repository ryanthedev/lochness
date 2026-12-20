// Fixture for RuleSecretLog. Every line marked "want" must be flagged once
// and no other line may be.
package s

import (
	"fmt"
	"log"
	"os"
)

type req struct{ AuthKey, AuthKeyID string }
type S struct{ Logf func(string, ...any) }

var logf func(string, ...any)

var msg = fmt.Sprintf("%v", privTop) // want

func cases(r req, k keys, ip addr, node pub, s S, t tb) error {
	var meshKey, meshPriv, authKey, privKey, Private string
	logf("%v", r.AuthKey)                     // want
	logf("%v", meshKey)                       // want
	logf("%v", meshPriv)                      // want
	log.Printf("%s", authKey)                 // want
	_ = fmt.Sprintf("%v", privKey)            // want (a call, but the line is commented)
	fmt.Fprintf(os.Stderr, "%v", k.DiscoPrivate) // want
	s.Logf("%v", k.MachinePrivate())          // want
	log.Println(wrap(privKey))                // want
	log.Print(
		meshKey, // want
	)
	log.Fatalf("%v", k.NodePrivate)  // want
	fmt.Fprintln(os.Stderr, authKey) // want

	logf("%s", node.ShortString())
	logf("%v", ip.IsPrivate())
	logf("AuthKey authKey priv meshKey NodePrivate")
	logf("%v", r.AuthKeyID)
	logf("%v", Private)
	other(r.AuthKey)
	(func(string, ...any) {})("%v", authKey) // a func-literal callee has no name
	t.Fatalf("%q", authKey) // want (non-test file: in scope)
	return fmt.Errorf("%v", k.NodePrivate()) // want
}

func (s *S) method() { logf("%v", privM) }    // want
func (s G[K]) generic() { logf("%v", privG) } // want
