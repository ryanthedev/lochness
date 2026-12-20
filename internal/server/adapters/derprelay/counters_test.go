package derprelay

import (
	"reflect"
	"sync/atomic"
	"testing"
)

// Counters has one entry per Stats field, named after it, and one per
// LinkStats field, named "Link" + it, each with its value.
func TestP5_DW_10_3_Counters(t *testing.T) {
	r := &Relay{}
	r.nFull.Add(1) // distinct values catch a swapped name
	r.nClosed.Add(2)
	r.nBadUpgrade.Add(3)
	for i, c := range []*atomic.Uint64{&r.ln.out, &r.ln.outBytes, &r.ln.outQueueFull, &r.ln.outWriteFailed, &r.ln.outSrcNotExported, &r.ln.outPairDenied, &r.ln.outNoLink, &r.ln.outDisco, &r.ln.in, &r.ln.inBytes, &r.ln.noLink,
		&r.ln.transit, &r.ln.srcNotImported, &r.ln.dstNotExported, &r.ln.pairDenied, &r.ln.disco, &r.ln.overBudget, &r.ln.injectDropped, &r.ln.injectReconnect} {
		c.Add(uint64(10 + i))
	}
	got := r.Counters()
	want := map[string]uint64{}
	for prefix, v := range map[string]reflect.Value{"": reflect.ValueOf(r.Stats()), "Link": reflect.ValueOf(r.LinkStats())} {
		for i := range v.NumField() {
			want[prefix+v.Type().Field(i).Name] = v.Field(i).Uint()
		}
	}
	if !reflect.DeepEqual(got, want) || len(want) != 3+19 {
		t.Fatalf("Counters() = %v, want %v", got, want)
	}
	seen := map[uint64]bool{}
	for _, v := range got {
		if seen[v] {
			t.Fatalf("two counters read the same field: %v", got)
		}
		seen[v] = true
	}
}
