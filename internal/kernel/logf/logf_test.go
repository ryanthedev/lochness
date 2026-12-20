package logf

import (
	"errors"
	"fmt"
	"testing"
)

// capture returns a Func that keeps each formatted line, and the lines.
func capture() (Func, *[]string) {
	var lines []string
	return func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }, &lines
}

func TestP5_DW_2_1_Discard(t *testing.T) {
	Discard("%v %d", "ignored", 1) // logs nothing and does not panic
	var f Func = Discard
	f("x")
}

func TestP5_DW_2_1_Or(t *testing.T) {
	Or(nil)("nil gives Discard: %d", 1)
	f, lines := capture()
	Or(f)("kept %d", 2)
	if len(*lines) != 1 || (*lines)[0] != "kept 2" {
		t.Fatalf("Or(f) lines = %q, want [kept 2]", *lines)
	}
}

func TestP5_DW_2_1_With(t *testing.T) {
	for _, tc := range []struct {
		prefix, format string
		args           []any
		want           string
	}{
		{"backend: ", "up %s", []any{"ok"}, "backend: up ok"},
		{"", "plain %d", []any{3}, "plain 3"},
		{"100%: ", "load %d%%", []any{9}, "100%: load 9%"},
		{"%s%v%%: ", "x=%d", []any{1}, "%s%v%%: x=1"},
	} {
		f, lines := capture()
		With(f, tc.prefix)(tc.format, tc.args...)
		if len(*lines) != 1 || (*lines)[0] != tc.want {
			t.Errorf("With(f, %q)(%q) = %q, want %q", tc.prefix, tc.format, *lines, tc.want)
		}
	}
}

func TestP5_DW_2_1_WithNested(t *testing.T) {
	f, lines := capture()
	With(With(f, "a: "), "b: ")("c")
	if (*lines)[0] != "a: b: c" {
		t.Fatalf("nested With = %q, want %q", (*lines)[0], "a: b: c")
	}
}

func TestP5_DW_2_1_WithNil(t *testing.T) {
	if With(nil, "") != nil {
		t.Fatal(`With(nil, "") is not nil`)
	}
	With(nil, "p: ")("a nil f discards") // must not panic
}

// named mimics tailscale's logger.Logf: a defined func type that a Func
// must be assignable to.
type named func(format string, args ...any)

func takeNamed(n named) named { return n }

func TestP5_DW_2_1_AliasAssignable(t *testing.T) {
	f, lines := capture()
	var g Func = f
	takeNamed(g)("via %s", "named")
	var back Func = named(g) // and back again
	back("again")
	if len(*lines) != 2 || (*lines)[0] != "via named" || (*lines)[1] != "again" {
		t.Fatalf("lines = %q", *lines)
	}
}

// closer returns err from Close.
type closer struct{ err error }

func (c closer) Close() error { return c.err }

// Close logs a failed Close, naming what was closed, and nothing on
// success; a nil Func discards.
func TestClose(t *testing.T) {
	f, lines := capture()
	Close(f, "the thing", closer{})
	Close(f, "the thing", closer{errors.New("boom")})
	if len(*lines) != 1 || (*lines)[0] != "closing the thing: boom" {
		t.Fatalf("lines = %q", *lines)
	}
	Close(nil, "the thing", closer{errors.New("boom")})
}
