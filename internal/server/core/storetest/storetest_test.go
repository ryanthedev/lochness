package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/ryanthedev/lochness/internal/server/core"
)

// The contract suite passes against the in-memory store.
func TestMemContract(t *testing.T) {
	Run(t, func(t *testing.T) core.Store {
		s := NewMem()
		t.Cleanup(func() { s.Close() })
		return s
	})
}

func TestMemClosed(t *testing.T) {
	s := NewMem()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(context.Background(), func(core.Tx) error { return nil }); !errors.Is(err, errClosed) {
		t.Fatalf("Update after Close = %v", err)
	}
}

// fakeTB records failures instead of stopping the test, so the helpers'
// failure branches run.
type fakeTB struct{ failed []string }

func (f *fakeTB) Helper() {}
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.failed = append(f.failed, format)
}

func TestHelpersReportFailures(t *testing.T) {
	f := &fakeTB{}
	must(f, errors.New("boom"))
	check(f, false, "check failed")
	notFound(f, errors.New("other"), "lookup")
	fails(f, NewMem(), "no error", func(core.Tx) error { return nil })
	if len(f.failed) != 4 {
		t.Fatalf("recorded %d failures, want 4: %q", len(f.failed), f.failed)
	}
	ok := &fakeTB{}
	must(ok, nil)
	check(ok, true, "")
	notFound(ok, core.ErrNotFound, "lookup")
	if len(ok.failed) != 0 {
		t.Fatalf("passing checks recorded failures: %q", ok.failed)
	}
}
