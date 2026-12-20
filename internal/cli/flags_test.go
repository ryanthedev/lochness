package cli

import (
	"strings"
	"testing"
)

// DW-17.1: a bad flag prints "lochness: <flag error>" and then exactly
// what --help prints for the same flag set, on stderr only, with exit 2;
// --help prints on stdout only, with exit 0.
func TestP5_DW_17_1_BadFlagAndHelp(t *testing.T) {
	f := &fakeClient{}
	for _, c := range []struct{ bad, help []string }{
		{[]string{"-x"}, []string{"--help"}},
		{[]string{"--socket", "/s", "-x", "up"}, []string{"-h"}},
		{[]string{"up", "-x"}, []string{"up", "--help"}},
		{[]string{"status", "--json", "-x"}, []string{"status", "-h"}},
	} {
		hcode, help, herr := run(f, c.help...)
		if hcode != 0 || herr != "" || !strings.HasPrefix(help, "usage: lochness") || !strings.Contains(help, "Flags:\n  -") {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q", c.help, hcode, help, herr)
		}
		code, out, errOut := run(f, c.bad...)
		if want := "lochness: flag provided but not defined: -x\n" + help; code != 2 || out != "" || errOut != want {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q; want stderr %q", c.bad, code, out, errOut, want)
		}
	}
	if f.reached {
		t.Fatal("a bad flag reached the daemon")
	}
}

// The other usage mistakes keep their text: "lochness: <msg>", the usage
// and the defaults, exit 2.
func TestUsageMistakesUnchanged(t *testing.T) {
	f := &fakeClient{}
	_, topHelp, _ := run(f, "--help")
	_, ipHelp, _ := run(f, "ip", "--help")
	_, statusHelp, _ := run(f, "status", "--help")
	for _, c := range []struct {
		args       []string
		msg, usage string
	}{
		{nil, "missing command", topHelp},
		{[]string{"frob"}, `unknown command "frob"`, topHelp},
		{[]string{"status", "extra"}, `unknown argument "extra"`, statusHelp},
		{[]string{"ip", "-4", "-6"}, "-4 and -6 exclude each other", ipHelp},
	} {
		code, out, errOut := run(f, c.args...)
		if want := "lochness: " + c.msg + "\n" + c.usage; code != 2 || out != "" || errOut != want {
			t.Fatalf("%v: exit %d, stdout %q, stderr %q; want stderr %q", c.args, code, out, errOut, want)
		}
	}
}
