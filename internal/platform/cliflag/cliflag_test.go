package cliflag

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"testing"
)

const usage = "usage: prog [flags]\n\nFlags:\n"

// defaults is what the flag set of newSet prints after the usage.
const defaults = "  -n int\n    \ta number\n  -v\tbe verbose\n"

func newSet() (*flag.FlagSet, *int, *bool) {
	fs := flag.NewFlagSet("prog sub", flag.ContinueOnError)
	return fs, fs.Int("n", 0, "a number"), fs.Bool("v", false, "be verbose")
}

func parse(args ...string) (code int, ok bool, stdout, stderr string) {
	fs, _, _ := newSet()
	var out, errOut bytes.Buffer
	code, ok = Parse(fs, args, "prog", usage, &out, &errOut)
	return code, ok, out.String(), errOut.String()
}

// DW-17.1: an unknown flag prints "<prog>: <flag error>", then the usage
// and the defaults, on stderr only, and exits 2.
func TestP5_DW_17_1_UnknownFlag(t *testing.T) {
	code, ok, out, errOut := parse("-x")
	if want := "prog: flag provided but not defined: -x\n" + usage + defaults; code != 2 || ok || out != "" || errOut != want {
		t.Fatalf("Parse(-x) = %d %v, stdout %q, stderr %q; want stderr %q", code, ok, out, errOut, want)
	}
}

// DW-17.1: --help and -h print the usage and the defaults on stdout only,
// and exit 0.
func TestP5_DW_17_1_Help(t *testing.T) {
	for _, arg := range []string{"--help", "-h", "-help"} {
		code, ok, out, errOut := parse(arg)
		if code != 0 || ok || out != usage+defaults || errOut != "" {
			t.Fatalf("Parse(%s) = %d %v, stdout %q, stderr %q", arg, code, ok, out, errOut)
		}
	}
}

// Every flag error takes the same path, not only an unknown flag.
func TestBadFlagValues(t *testing.T) {
	for msg, args := range map[string][]string{
		`invalid value "abc" for flag -n: parse error`:      {"-n=abc"},
		"flag needs an argument: -n":                        {"-n"},
		`invalid boolean value "maybe" for -v: parse error`: {"-v=maybe"},
		"flag provided but not defined: -x":                 {"-v", "--x"},
		"bad flag syntax: ---n":                             {"---n"},
	} {
		code, ok, out, errOut := parse(args...)
		if want := "prog: " + msg + "\n" + usage + defaults; code != 2 || ok || out != "" || errOut != want {
			t.Errorf("Parse(%q) = %d %v, stdout %q, stderr %q; want stderr %q", args, code, ok, out, errOut, want)
		}
	}
}

func TestParseOK(t *testing.T) {
	fs, n, v := newSet()
	var out, errOut bytes.Buffer
	code, ok := Parse(fs, []string{"-n", "3", "-v", "rest", "-x"}, "prog", usage, &out, &errOut)
	if code != 0 || !ok || *n != 3 || !*v || out.Len()+errOut.Len() != 0 {
		t.Fatalf("Parse = %d %v, n %d, v %v, stdout %q, stderr %q", code, ok, *n, *v, out.String(), errOut.String())
	}
	// Positional arguments are the caller's: Parse stops at the first.
	if got := fs.Args(); len(got) != 2 || got[0] != "rest" || got[1] != "-x" {
		t.Fatalf("Args() = %q", got)
	}
}

// A flag set is parsed again after its first positional argument (the
// server CLI's loop); a bad flag in the second pass reads the same.
func TestParseAgain(t *testing.T) {
	fs, n, _ := newSet()
	var out, errOut bytes.Buffer
	if _, ok := Parse(fs, []string{"-n", "1", "5", "-x"}, "prog", usage, &out, &errOut); !ok {
		t.Fatalf("first pass failed: %q", errOut.String())
	}
	code, ok := Parse(fs, fs.Args()[1:], "prog", usage, &out, &errOut)
	if want := "prog: flag provided but not defined: -x\n" + usage + defaults; code != 2 || ok || *n != 1 || out.Len() != 0 || errOut.String() != want {
		t.Fatalf("second pass = %d %v, stdout %q, stderr %q", code, ok, out.String(), errOut.String())
	}
}

// The flag package writes nothing of its own: not to the flag set's
// earlier output, nor to the process's stderr.
func TestParseSilencesFlagPackage(t *testing.T) {
	fs, _, _ := newSet()
	var earlier bytes.Buffer
	fs.SetOutput(&earlier)
	code, _ := Parse(fs, []string{"-x"}, "prog", usage, io.Discard, io.Discard)
	if code != 2 || earlier.Len() != 0 {
		t.Fatalf("code %d, the flag package wrote %q", code, earlier.String())
	}
}

func TestFail(t *testing.T) {
	fs, _, _ := newSet()
	var w bytes.Buffer
	if code := Fail(&w, fs, "prog", usage, `unknown argument "extra"`); code != 2 ||
		w.String() != "prog: unknown argument \"extra\"\n"+usage+defaults {
		t.Fatalf("Fail = %d, wrote %q", code, w.String())
	}
}

func TestUsageError(t *testing.T) {
	if got := (UsageError{Msg: "-4 and -6 exclude each other"}).Error(); got != "-4 and -6 exclude each other" {
		t.Fatalf("Error() = %q", got)
	}
}

func TestExitCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
	}{
		{nil, 0},
		{errors.New("daemon not running"), 1},
		{UsageError{Msg: "bad"}, 2},
		{fmt.Errorf("up: %w", UsageError{Msg: "bad"}), 2},
		{errors.Join(errors.New("x"), UsageError{Msg: "bad"}), 2},
	} {
		if got := ExitCode(c.err); got != c.want {
			t.Errorf("ExitCode(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}

// failAfter fails every write after the first n.
type failAfter struct {
	n   int
	out bytes.Buffer
}

func (w *failAfter) Write(p []byte) (int, error) {
	if w.n == 0 {
		return 0, errors.New("stdout closed")
	}
	w.n--
	return w.out.Write(p)
}

// WriteTable aligns the cells and returns a failed write whether it
// happens in tabwriter's Write (a one-cell line, here a value holding a
// newline, makes Write flush the rows above it) or in its Flush.
func TestWriteTable(t *testing.T) {
	var out bytes.Buffer
	if err := WriteTable(&out, []byte("a\tbb\nccc\td\n")); err != nil || out.String() != "a    bb\nccc  d\n" {
		t.Fatalf("err %v, out %q", err, out.String())
	}
	for name, text := range map[string]string{
		"in Write": "state:\tRunning\nwarning:\tline one\nline two\n",
		"in Flush": "state:\tRunning\n",
	} {
		if err := WriteTable(&failAfter{}, []byte(text)); err == nil || err.Error() != "stdout closed" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A write that fails once, in the early flush, is returned, and the
	// tabwriter is not flushed again: after a failed Write, its Flush
	// can return nil or even panic (text/tabwriter keeps a half-written
	// buffer).
	once := &failOnce{}
	if err := WriteTable(once, []byte("state:\tRunning\nwarning:\tline one\nline two\nlast:\tx\n")); err == nil || err.Error() != "stdout closed" {
		t.Errorf("fail once: err = %v", err)
	}
}

// failOnce fails its first write only.
type failOnce struct {
	failed bool
	out    bytes.Buffer
}

func (w *failOnce) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, errors.New("stdout closed")
	}
	return w.out.Write(p)
}
