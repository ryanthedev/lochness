package logtest

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

func TestP5_DW_2_1_RecorderFormats(t *testing.T) {
	var r Recorder
	if len(r.Lines()) != 0 || r.Has("") {
		t.Fatalf("zero Recorder: Lines %q, Has(\"\") %v", r.Lines(), r.Has(""))
	}
	var f func(string, ...any) = r.Logf // a logf.Func-shaped method value
	f("peer %s: %v", "abc", fmt.Errorf("refused"))
	f("100%%")
	if got, want := r.Lines(), []string{"peer abc: refused", "100%"}; !slices.Equal(got, want) {
		t.Fatalf("Lines = %q, want %q", got, want)
	}
	if !r.Has("abc: ref") || !r.Has("100%") || r.Has("%s") || r.Has("missing") {
		t.Fatal("Has does not match formatted lines")
	}
}

func TestP5_DW_2_1_RecorderLinesIsACopy(t *testing.T) {
	var r Recorder
	r.Logf("one")
	l := r.Lines()
	l[0] = "changed"
	if r.Lines()[0] != "one" {
		t.Fatal("Lines shares its backing array with the Recorder")
	}
}

// Run under -race: Logf, Lines and Has from many goroutines at once.
func TestP5_DW_2_1_RecorderConcurrent(t *testing.T) {
	var r Recorder
	var wg sync.WaitGroup
	const n = 50
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Logf("line %d", i)
			_ = r.Lines()
			_ = r.Has("line")
		}()
	}
	wg.Wait()
	got := r.Lines()
	for i := range n {
		if !slices.Contains(got, fmt.Sprintf("line %d", i)) {
			t.Fatalf("line %d missing from %d lines", i, len(got))
		}
	}
	if len(got) != n {
		t.Fatalf("got %d lines, want %d", len(got), n)
	}
}
