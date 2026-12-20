package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCapture(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func fixture(name string) (root, profile string) {
	root = filepath.Join("testdata", name)
	return root, filepath.Join(root, "cover.out")
}

// The full fixture is at 100%: its exempt main, doc-only and type-only
// files, empty function body, testdata tree, _-prefixed dir and nested
// module do not count against it.
func TestFullFixturePasses(t *testing.T) {
	root, profile := fixture("full")
	code, out, errOut := runCapture("-root", root, profile)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	want := "ok    a 100.0%\nok    cmd/x 100.0%\ncovercheck: ok: 2 packages at 100%\n"
	if out != want {
		t.Fatalf("stdout:\n%s\nwant:\n%s", out, want)
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

// A report that cannot be printed exits 2, and says why.
func TestReportWriteFails(t *testing.T) {
	root, profile := fixture("full")
	var errOut bytes.Buffer
	if code := run([]string{"-root", root, profile}, failingWriter{}, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "covercheck: printing the report: stdout closed") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

// DW-1.7: a package with one uncovered statement fails, and the block is
// named; a main that does more than os.Exit(run(...)) is not exempt.
func TestDW_1_7_UncoveredStatementFails(t *testing.T) {
	root, profile := fixture("uncovered")
	code, out, _ := runCapture("-root", root, profile)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout:\n%s", code, out)
	}
	for _, want := range []string{
		"FAIL  a 75.0% (3 of 4 statements)\n      uncovered a/a.go:5.11,7.3\n",
		"FAIL  cmd/y 33.3% (1 of 3 statements)\n      uncovered cmd/y/main.go:5.13,8.2\n",
		"covercheck: FAIL: coverage below 100%\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
}

// DW-1.7: a non-test file with statements that no profile mentions (here
// behind a build tag this platform never builds) fails the gate.
func TestDW_1_7_FileAbsentFromProfileFails(t *testing.T) {
	root, profile := fixture("missing")
	code, out, _ := runCapture("-root", root, profile)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stdout:\n%s", code, out)
	}
	want := "FAIL  a 100.0% (4 of 4 statements)\n      missing   a/b_never.go (has statements, absent from every profile)\n"
	if !strings.Contains(out, want) {
		t.Fatalf("stdout lacks %q:\n%s", want, out)
	}
}

// A package whose only file is missing shows as 0 of 0 statements.
func TestMissingOnlyFile(t *testing.T) {
	root, _ := fixture("missing")
	empty := writeProfile(t, "mode: set\n")
	code, out, _ := runCapture("-root", root, empty)
	if code != 1 || !strings.Contains(out, "FAIL  a 100.0% (0 of 0 statements)\n      missing   a/a.go") {
		t.Fatalf("exit %d, stdout:\n%s", code, out)
	}
}

func writeProfile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cover.out")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Profiles are merged: a block covered in any profile is covered (the
// macOS profile plus the Linux one). Blocks outside the module or of files
// the tree lacks are ignored.
func TestProfilesMerge(t *testing.T) {
	root, _ := fixture("uncovered")
	_, profile := fixture("uncovered")
	extra := writeProfile(t, strings.Join([]string{
		"mode: set",
		"example.com/fix/a/a.go:5.11,7.3 1 1",
		"example.com/fix/cmd/y/main.go:5.13,8.2 2 1",
		"example.com/fix/gone/gone.go:1.1,2.2 1 0",
		"example.org/other/x.go:1.1,2.2 1 0",
		"",
	}, "\n"))
	code, out, errOut := runCapture("-root", root, profile, extra)
	if code != 0 {
		t.Fatalf("exit %d, stdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
}

// Uncovered blocks are listed in line order, not string order.
func TestUncoveredBlocksInLineOrder(t *testing.T) {
	root, _ := fixture("full")
	p := writeProfile(t, strings.Join([]string{
		"mode: set",
		"example.com/fix/a/a.go:11.30,11.46 1 0",
		"example.com/fix/a/a.go:4.24,5.11 1 0",
		"example.com/fix/a/a.go:8.2,8.14 1 0",
		"example.com/fix/a/a.go:5.11,7.3 1 0",
		"example.com/fix/cmd/x/run.go:3.29,3.49 1 1",
		"",
	}, "\n"))
	code, out, _ := runCapture("-root", root, p)
	want := "FAIL  a 0.0% (0 of 4 statements)\n" +
		"      uncovered a/a.go:4.24,5.11\n      uncovered a/a.go:5.11,7.3\n" +
		"      uncovered a/a.go:8.2,8.14\n      uncovered a/a.go:11.30,11.46\n"
	if code != 1 || !strings.Contains(out, want) {
		t.Fatalf("exit %d, stdout:\n%s\nwant:\n%s", code, out, want)
	}
}

func TestDW_1_7_Help(t *testing.T) {
	code, _, errOut := runCapture("--help")
	if code != 0 || !strings.Contains(errOut, "usage: covercheck") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestUsageAndInputErrors(t *testing.T) {
	root, profile := fixture("full")
	unreadable := t.TempDir()
	os.WriteFile(filepath.Join(unreadable, "go.mod"), []byte("module example.com/u\n"), 0o644)
	os.Mkdir(filepath.Join(unreadable, "sub"), 0o755)
	os.Chmod(filepath.Join(unreadable, "sub"), 0)
	t.Cleanup(func() { os.Chmod(filepath.Join(unreadable, "sub"), 0o755) })
	badSrc := t.TempDir()
	os.WriteFile(filepath.Join(badSrc, "go.mod"), []byte("module example.com/b\n"), 0o644)
	os.WriteFile(filepath.Join(badSrc, "b.go"), []byte("package"), 0o644)

	cases := map[string]struct {
		args []string
		want string
	}{
		"unknown flag":    {[]string{"-bogus"}, "flag provided but not defined"},
		"no profiles":     {[]string{"-root", root}, "no coverage profiles given"},
		"missing profile": {[]string{"-root", root, filepath.Join(root, "nope.out")}, "no such file"},
		"no go.mod":       {[]string{"-root", t.TempDir(), profile}, "go.mod"},

		"syntax error": {[]string{"-root", badSrc, profile}, "b.go"},
		"no colon":     {[]string{"-root", root, writeProfile(t, "mode: set\nnonsense\n")}, "cover.out:2: malformed profile line: no file name"},
		"field count":  {[]string{"-root", root, writeProfile(t, "x.go:1.1,2.2 1\n")}, "want <range> <stmts> <count>"},
		"bad numbers":  {[]string{"-root", root, writeProfile(t, "x.go:a.1,2.2 b c\n")}, "malformed profile line: strconv.Atoi"},
	}
	if os.Geteuid() != 0 { // root ignores file modes
		cases["unreadable tree"] = struct {
			args []string
			want string
		}{[]string{"-root", unreadable, profile}, "permission denied"}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCapture(tc.args...)
			if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q; want 2 and %q", code, out, errOut, tc.want)
			}
		})
	}
}

func TestIsExemptMain(t *testing.T) {
	cases := map[string]bool{
		"func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }": true,
		"func main() { os.Exit(run()) }":                                  true,
		"func (T) main() { os.Exit(run()) }":                              false,
		"func other() { os.Exit(run()) }":                                 false,
		"func main()":                                                     false,
		"func main() {}":                                                  false,
		"func main() { x(); os.Exit(run()) }":                             false,
		"func main() { return }":                                          false,
		"func main() { os.Exit(run(), 1) }":                               false,
		"func main() { exit(run()) }":                                     false,
		"func main() { os.Quit(run()) }":                                  false,
		"func main() { a.os.Exit(run()) }":                                false,
		"func main() { sys.Exit(run()) }":                                 false,
		"func main() { os.Exit(0) }":                                      false,
		"func main() { os.Exit(x.run()) }":                                false,
		"func main() { os.Exit(start()) }":                                false,
	}
	for src, want := range cases {
		f, err := parser.ParseFile(token.NewFileSet(), "m.go", "package main\n"+src+"\n", 0)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		var fn *ast.FuncDecl
		for _, d := range f.Decls {
			fn = d.(*ast.FuncDecl)
		}
		if got := isExemptMain(fn); got != want {
			t.Errorf("isExemptMain(%s) = %v, want %v", src, got, want)
		}
	}
}
