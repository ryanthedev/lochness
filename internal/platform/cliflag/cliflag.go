package cliflag

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
)

// Parse parses args into fs. On --help (or -h) it prints usage and fs's
// flag defaults to stdout and returns (0, false). On a bad flag it prints
// "<prog>: <flag error>", the usage and the defaults to stderr and
// returns (2, false). Otherwise it returns (0, true). The flag package's
// own output is discarded, so nothing is printed twice.
func Parse(fs *flag.FlagSet, args []string, prog, usage string, stdout, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	switch {
	case err == nil:
		return 0, true
	case errors.Is(err, flag.ErrHelp):
		printUsage(stdout, fs, usage)
		return 0, false
	}
	return Fail(stderr, fs, prog, usage, err.Error()), false
}

// Fail prints "<prog>: <msg>", the usage and fs's flag defaults to w and
// returns 2, the usage-error exit code.
func Fail(w io.Writer, fs *flag.FlagSet, prog, usage, msg string) int {
	Say(w, "%s: %s\n", prog, msg)
	printUsage(w, fs, usage)
	return 2
}

// Say prints one of a CLI's own messages to w: a diagnostic on stderr,
// or a progress line on stdout that is not the command's result. A
// failed write to the terminal has nowhere left to be reported, and the
// exit code still says how the command ended, so Say drops the write's
// error; it is the one place the CLIs do. A command's result (what a
// script reads) is written with its error checked instead.
func Say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // drop: a CLI message has nowhere left to report a failed write (see Say)
}

// WriteTable writes text, tab-separated cells one row per line, to w
// as aligned columns (minimum width 0, tab width 4, padding 2, spaces)
// and returns the first write error. Build text in a bytes.Buffer, whose
// writes cannot fail: a tabwriter's own Write and Flush each report an
// error once, so the error of a row written before the last is lost to
// a later Flush.
func WriteTable(w io.Writer, text []byte) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := tw.Write(text); err != nil {
		return err
	}
	return tw.Flush()
}

func printUsage(w io.Writer, fs *flag.FlagSet, usage string) {
	Say(w, "%s", usage)
	fs.SetOutput(w)
	fs.PrintDefaults()
}

// UsageError is a mistake in the command line: a command returns it, and
// its CLI prints the usage and exits 2.
type UsageError struct{ Msg string }

func (e UsageError) Error() string { return e.Msg }

// ExitCode maps a command's error to its exit code: 0 for nil, 2 for a
// UsageError (wrapped or not), 1 for anything else.
func ExitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.As(err, new(UsageError)):
		return 2
	}
	return 1
}
