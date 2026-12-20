package stunserver

import (
	"reflect"
	"testing"
)

// Counters has one entry per Stats field, named after it, with its value.
func TestP5_DW_10_3_Counters(t *testing.T) {
	s := &Server{}
	s.answered.Add(1) // distinct values catch a swapped name
	s.ignored.Add(2)
	for range 3 {
		s.readFails.Fail()
	}
	for range 4 {
		s.writeFails.Fail()
	}
	got, st := s.Counters(), reflect.ValueOf(s.Stats())
	want := map[string]uint64{}
	for i := range st.NumField() {
		want[st.Type().Field(i).Name] = st.Field(i).Uint()
	}
	if !reflect.DeepEqual(got, want) || len(want) != 4 {
		t.Fatalf("Counters() = %v, want %v", got, want)
	}
}
