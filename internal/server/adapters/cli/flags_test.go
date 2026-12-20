package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/ryanthedev/lochness/internal/server/core"
)

// DW-17.1: a bad flag prints "lochness-server: <flag error>" and then
// exactly what --help prints for the same flag set, on stderr only, with
// exit 2; --help prints on stdout only, with exit 0.
func TestP5_DW_17_1_BadFlagAndHelp(t *testing.T) {
	h := newHarness()
	opened := false
	h.deps.OpenStore = func(string) (core.Store, error) { opened = true; return nil, errors.New("not here") }
	for _, c := range []struct {
		bad, help []string
		msg       string
	}{
		{[]string{"-x"}, []string{"--help"}, "flag provided but not defined: -x"},
		{[]string{"key", "-x"}, []string{"key", "--help"}, "flag provided but not defined: -x"},
		// The flags after the first positional argument are a second pass.
		{[]string{"nodes", "delete", "5", "-x"}, []string{"nodes", "delete", "-h"}, "flag provided but not defined: -x"},
		{[]string{"serve", "--max-conns=abc"}, []string{"serve", "--help"}, `invalid value "abc" for flag -max-conns: parse error`},
		{[]string{"init", "--state"}, []string{"init", "--help"}, "flag needs an argument: -state"},
	} {
		hcode, help, herr := h.run(c.help...)
		if hcode != 0 || herr != "" || !strings.HasPrefix(help, "usage: lochness-server") {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", c.help, hcode, help, herr)
		}
		code, out, errOut := h.run(c.bad...)
		if want := "lochness-server: " + c.msg + "\n" + help; code != 2 || out != "" || errOut != want {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q; want stderr %q", c.bad, code, out, errOut, want)
		}
	}
	if opened {
		t.Fatal("a bad flag opened the store")
	}
}

// The other usage mistakes keep their text: "lochness-server: <msg>" and
// the usage without the flag defaults, exit 2.
func TestUsageMistakesUnchanged(t *testing.T) {
	h := newHarness()
	_, topHelp, _ := h.run("--help")
	_, deleteHelp, _ := h.run("nodes", "delete", "--help")
	deleteUsage, _, _ := strings.Cut(deleteHelp, "Flags:\n")
	for _, c := range []struct {
		args       []string
		msg, usage string
	}{
		{nil, "missing command", topHelp},
		{[]string{"extra"}, `unknown argument "extra" (not a command)`, topHelp},
		{[]string{"nodes", "delete"}, "nodes delete takes 1 argument(s), got 0", deleteUsage + "Flags:\n"},
		{[]string{"nodes", "delete", "abc"}, `node ID "abc" is not a positive integer`, deleteUsage + "Flags:\n"},
	} {
		code, out, errOut := h.run(c.args...)
		if want := "lochness-server: " + c.msg + "\n" + c.usage; code != 2 || out != "" || errOut != want {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q; want stderr %q", c.args, code, out, errOut, want)
		}
	}
}
