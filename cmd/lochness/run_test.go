package main

import (
	"bytes"
	"strings"
	"testing"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// DW-1.7: --help (and -h) prints usage on stdout and exits 0.
func TestDW_1_7_Help(t *testing.T) {
	for _, arg := range []string{"--help", "-h"} {
		code, out, errOut := runCapture(arg)
		if code != 0 || !strings.HasPrefix(out, "usage: lochness") || errOut != "" {
			t.Fatalf("run(%s) = %d, stdout %q, stderr %q", arg, code, out, errOut)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag":    {[]string{"--bogus"}, "flag provided but not defined: -bogus"},
		"unknown command": {[]string{"extra"}, "unknown command \"extra\""},
		"nothing to do":   {nil, "missing command"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("run(%v) = %d, stdout %q, stderr %q", tc.args, code, out, errOut)
			}
		})
	}
}

// The real wiring: without a daemon, a command fails naming the socket.
func TestNoDaemon(t *testing.T) {
	code, out, errOut := runCapture("--socket", "/nonexistent/lochnessd.sock", "status")
	if code != 1 || out != "" || !strings.Contains(errOut, "cannot reach lochnessd at /nonexistent/lochnessd.sock") {
		t.Fatalf("run = %d, stdout %q, stderr %q", code, out, errOut)
	}
}
