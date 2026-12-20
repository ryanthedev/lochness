//go:build !ios

package main

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// DW-17.1: a bad flag prints "lochnessd: <flag error>" and then exactly
// what --help prints, on stderr only, with exit 2; --help and -h print on
// stdout only, with exit 0. Neither touches the state dir.
func TestP5_DW_17_1_BadFlagAndHelp(t *testing.T) {
	state := t.TempDir() + "/state"
	code, help, errOut := runCapture("--state", state, "--help")
	if code != 0 || errOut != "" || !strings.HasPrefix(help, "usage: lochnessd") || !strings.Contains(help, "  -socket-group GROUP") {
		t.Fatalf("--help: exit %d, stdout %q, stderr %q", code, help, errOut)
	}
	if code, out, errOut := runCapture("-h"); code != 0 || out != help || errOut != "" {
		t.Fatalf("-h: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for args, msg := range map[string]string{
		"-x":                       "flag provided but not defined: -x",
		"--print-node-key -x":      "flag provided but not defined: -x",
		"--print-node-key=maybe":   `invalid boolean value "maybe" for -print-node-key: parse error`,
		"--tun userspace --socket": "flag needs an argument: -socket",
	} {
		code, out, errOut := runCapture(append([]string{"--state", state}, strings.Fields(args)...)...)
		if want := "lochnessd: " + msg + "\n" + help; code != 2 || out != "" || errOut != want {
			t.Fatalf("%s: exit %d, stdout %q, stderr %q; want stderr %q", args, code, out, errOut, want)
		}
	}
	// An unknown positional argument keeps its text.
	if code, out, errOut := runCapture("--state", state, "extra"); code != 2 || out != "" || errOut != "lochnessd: unknown argument \"extra\"\n"+help {
		t.Fatalf("extra: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(state); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the state dir was touched: %v", err)
	}
}
