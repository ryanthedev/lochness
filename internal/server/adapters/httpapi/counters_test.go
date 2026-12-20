package httpapi

import (
	"reflect"
	"testing"
)

// Counters has one entry per Stats field, named after it, with its value.
func TestP5_DW_10_3_Counters(t *testing.T) {
	s := New(Options{})
	n := &s.n
	for i, c := range []interface{ Add(uint64) uint64 }{&n.rateLimited, &n.badUpgrade, &n.badHandshake, &n.connCapRefused,
		&n.badRequest, &n.badVersion, &n.unknownRoute, &n.notAuthorized, &n.streamLimited, &n.poolExhausted,
		&n.noDiscoKey, &n.handshakeFailed} {
		c.Add(uint64(i + 1)) // distinct values catch a swapped name
	}
	got, st := s.Counters(), reflect.ValueOf(s.Stats())
	want := map[string]uint64{}
	for i := range st.NumField() {
		want[st.Type().Field(i).Name] = st.Field(i).Uint()
	}
	if !reflect.DeepEqual(got, want) || len(want) != 12 {
		t.Fatalf("Counters() = %v, want %v", got, want)
	}
}
