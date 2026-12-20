// Fixture for RuleDrop. Every line naming something "bad" must be flagged
// and no other line may be.
package d

import (
	bad "time"
)

type T int
type G[K any] struct{ k K }
type P[K, V any] struct{}
type I interface{}
type R struct{}

func f() int                 { return 0 }
func g() (int, error)        { return 0, nil }
func h(int) int              { return 0 }
func badF() int              { return 0 }
func badG() (int, error)     { return 0, nil }
func badId[K any](k K) K     { return k }
func (R) badM() int          { return 0 }

var _ I = (*T)(nil) // a declaration, not an assignment
var _ = f()

func cases(x int, s string, ch chan int, v any) {
	var err error
	var r R

	_ = badF()
	_, _ = badG()
	_ = badF() //
	_ = badF() /* */
	// a reason on the line above does not count
	_ = badF()
	_ = bad.Duration(1)
	_, _ = 1, badF()
	_ = (badF)()
	_ = badId[int](1)
	_ = r.badM()
	_ = badTestOnly(1)
	_ = func() int { return badF() }()
	_ = (func() int { return 0 })() // a commented func-literal call
	_ = badF; _ = badF()
	_ = x

	_ = f() // drop: reason
	_ = f() /* reason */
	_, _ = g() // reason
	_ = h(
		1,
	) // reason on the last line
	_ = h( // reason on the first line
		1,
	)
	_ = x
	_ = <-ch
	_ = s[0]
	_ = v.(int)
	_, err = g()
	x, _ = g()
	x = f()
	_ = T(1)
	_ = int(x)
	_ = []byte(s)
	_ = (*T)(nil)
	_ = (T)(1)
	_ = [2]int([2]int{})
	_ = map[string]int(nil)
	_ = chan int(nil)
	_ = (func())(nil)
	_ = interface{}(1)
	_ = struct{}(struct{}{})
	_ = G[int](G[int]{})
	_ = P[int, string](P[int, string]{})
	_ = O(1)
	type L int
	_ = L(1)
	_ = any(x)
	_ = GenT(1)
	_ = err
}
