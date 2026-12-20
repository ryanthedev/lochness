package buildcheck

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// errFixture is the RuleErrDrop fixture module (its own go.mod, stdlib
// only), listed by the real go list.
var errFixture = fixture("errcheck", "mod")

// RuleErrDrop flags exactly the lines marked "bad" in the fixture, each
// once though most are found on all three platforms: bare calls, defer,
// go, blank assignments (one-to-one, from a tuple, package-level), calls
// through parentheses, methods, method expressions, func-typed fields
// and func values, writers off the allowlist, an empty `// drop:` and a
// reason on the line above. A linux-only file and an ios-only cgo file
// are read on their platform (the cgo one through its //line
// directives); test and generated files never are. Allowlisted callees
// and writers, conversions, builtins, non-error results and `// drop:
// <reason>` on a statement's first or last line pass.
func TestErrDropFixture(t *testing.T) {
	vs, err := CheckErrors(errFixture)
	if err != nil {
		t.Fatal(err)
	}
	got := positions(vs, RuleErrDrop)
	want := markedLines(t, errFixture, "bad", fixtureFiles()...)
	want = slices.DeleteFunc(want, func(p string) bool { return p == "fix.go:1" }) // the package comment
	if !slices.Equal(got, want) {
		t.Fatalf("flagged:\n%s\nwant:\n%s\nviolations:\n%v", strings.Join(got, "\n"), strings.Join(want, "\n"), vs)
	}
	if len(got) != len(vs) {
		t.Fatalf("got %d violations for %d positions: %v", len(vs), len(got), vs)
	}
}

// fixtureFiles are the fixture's files that hold marked lines on this
// host: cgo_ios.go only where the ios pass runs (a macOS host).
func fixtureFiles() []string {
	files := []string{"fix.go", "generic.go", "sub/sub.go", "only_linux.go", "gen.go", "fix_test.go"}
	if runtime.GOOS == "darwin" {
		files = append(files, "cgo_ios.go")
	}
	return files
}

// The ios pass (cgo on, Xcode's toolchain) runs only on a macOS host.
func TestErrPlatformsFor(t *testing.T) {
	names := func(ps []platform) (s []string) {
		for _, p := range ps {
			s = append(s, p.goos)
		}
		return s
	}
	if got := names(errPlatformsFor("darwin")); !slices.Equal(got, []string{"darwin", "linux", "ios"}) {
		t.Errorf("darwin host: %v", got)
	}
	if got := names(errPlatformsFor("linux")); !slices.Equal(got, []string{"darwin", "linux"}) {
		t.Errorf("linux host: %v", got)
	}
	if !slices.Equal(errPlatforms, errPlatformsFor(runtime.GOOS)) {
		t.Errorf("errPlatforms %v is not this host's", errPlatforms)
	}
}

// A violation names the callee and the way out.
func TestErrDropMessage(t *testing.T) {
	vs, err := CheckErrors(errFixture)
	if err != nil {
		t.Fatal(err)
	}
	msgs := map[string]string{}
	for _, v := range vs {
		msgs[v.Pos] = v.Msg
	}
	for at, want := range map[[2]string]string{
		{"fix.go", "// bad: bare call\n"}:                         "the error result of example.com/fix.f is dropped",
		{"fix.go", "// bad: defer"}:                               "defer drops the error result of example.com/fix.f",
		{"fix.go", "// bad: go"}:                                  "go drops the error result of example.com/fix.f",
		{"fix.go", "// bad: blank\n"}:                             "the error result of example.com/fix.f is assigned to _",
		{"fix.go", "// bad: method\n"}:                            "the error result of example.com/fix.T.M is dropped",
		{"fix.go", "// bad: func value"}:                          "the error result of this call is dropped",
		{"fix.go", "// bad: net.Conn.Write"}:                      "the error result of net.Conn.Write is dropped",
		{"generic.go", "// bad: an instantiated generic func\n"}:  "the error result of example.com/fix.gf is dropped",
		{"generic.go", "// bad: an instantiated generic func of"}: "the error result of example.com/fix/sub.G is dropped",
		{"generic.go", "// bad: not a network connection"}:        "the error result of example.com/fix.closer.Close is dropped",
	} {
		pos := fixtureLine(t, at[0], at[1])
		if !strings.HasPrefix(msgs[pos], want+": ") || !strings.Contains(msgs[pos], "// drop: <reason>") {
			t.Errorf("%s: %q, want %q and the drop form", pos, msgs[pos], want)
		}
	}
}

// fixtureLine is "file:line" of the errcheck fixture line holding marker (which may
// end in a newline to match a line's end).
func fixtureLine(t *testing.T, file, marker string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(errFixture, file))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(src), marker)
	if i < 0 {
		t.Fatalf("%s holds no %q", file, marker)
	}
	return file + ":" + strconv.Itoa(strings.Count(string(src[:i]), "\n")+1)
}

// The real tree passes RuleErrDrop on every platform, every allowlist
// entry still matches a call in the tree (an entry nothing uses is
// stale), and every entry says why. The check's wall time is logged.
func TestErrDropRealTree(t *testing.T) {
	start := time.Now()
	vs, used, err := checkErrors(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("CheckErrors on the real tree: %v", time.Since(start))
	for _, v := range vs {
		t.Error(v)
	}
	for name, allow := range map[string]map[string]string{
		"errCalleeAllowlist": errCalleeAllowlist, "errWriterAllowlist": errWriterAllowlist, "errSiteAllowlist": errSiteAllowlist,
	} {
		for k, why := range allow {
			if !used[k] {
				t.Errorf("%s entry %q matches no call any more: remove it", name, k)
			}
			if strings.TrimSpace(why) == "" {
				t.Errorf("%s entry %q gives no reason", name, k)
			}
		}
	}
}

// A site in errSiteAllowlist is not reported, and is marked used: with
// fix.go's Bad allowlisted, only the marked lines outside Bad remain.
func TestErrSiteAllowlist(t *testing.T) {
	saved := errSiteAllowlist
	errSiteAllowlist = map[string]string{"fix.go:Bad": "fixture"}
	t.Cleanup(func() { errSiteAllowlist = saved })
	vs, used, err := checkErrors(errFixture)
	if err != nil {
		t.Fatal(err)
	}
	if !used["fix.go:Bad"] {
		t.Error("the site entry is not marked used")
	}
	src, err := os.ReadFile(filepath.Join(errFixture, "fix.go"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(src), "\n")
	start := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "func Bad(") }) + 1
	end := start + slices.Index(lines[start:], "}") + 1
	want := slices.DeleteFunc(markedLines(t, errFixture, "bad", fixtureFiles()...), func(p string) bool {
		n, _ := strconv.Atoi(strings.TrimPrefix(p, "fix.go:"))
		return p == "fix.go:1" || n >= start && n <= end
	})
	if got := positions(vs, RuleErrDrop); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// goListTyped lists with -export -compiled, after -deps -json.
func TestGoListTypedCmd(t *testing.T) {
	cmd := goListCmd("d", "linux", "arm64", false, "-export", "-compiled")
	if want := []string{"list", "-deps", "-json", "-export", "-compiled", "./..."}; !slices.Equal(cmd.Args[1:], want) {
		t.Fatalf("args %v, want %v", cmd.Args[1:], want)
	}
	_, err := goListTyped(t.TempDir(), "linux", "arm64", false)
	if err == nil || !strings.Contains(err.Error(), "go list -export -compiled (linux/arm64)") {
		t.Fatalf("err = %v", err)
	}
}

// scriptGoListTyped makes goListTyped return out, or err.
func scriptGoListTyped(t *testing.T, out string, err error) {
	t.Helper()
	saved := goListTyped
	goListTyped = func(string, string, string, bool) ([]byte, error) { return []byte(out), err }
	t.Cleanup(func() { goListTyped = saved })
}

// stdExport is the export data file of a standard package.
func stdExport(t *testing.T, pkg string) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-export", "-f", "{{.Export}}", pkg).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// pkgJSON is one go list record.
func pkgJSON(t *testing.T, p typedPkg) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An import path mapped by ImportMap is imported as the path it maps to.
func TestErrDropImportMap(t *testing.T) {
	root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n",
		"x/x.go": "package x\n\nimport alias \"alias\"\n\nfunc F() { alias.Println() }\n"})
	scriptGoListTyped(t, pkgJSON(t, typedPkg{ImportPath: "fmt", Export: stdExport(t, "fmt")})+
		pkgJSON(t, typedPkg{ImportPath: testMod + "/x", Dir: filepath.Join(root, "x"), CompiledGoFiles: []string{"x.go"},
			ImportMap: map[string]string{"alias": "fmt"}}), nil)
	vs, err := CheckErrors(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := positions(vs, RuleErrDrop); !slices.Equal(got, []string{"x/x.go:5"}) {
		t.Fatalf("got %v", vs)
	}
}

func TestCheckErrorsErrors(t *testing.T) {
	if _, err := CheckErrors(t.TempDir()); err == nil {
		t.Fatal("CheckErrors without go.mod: no error")
	}
	root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n",
		"bad/bad.go":    "package bad\n\nvar V int = \"s\"\n",
		"imp/imp.go":    "package imp\n\nimport \"fmt\"\n\nvar _ = fmt.Sprint\n",
		"syntax/syn.go": "package syn\n\nfunc {\n",
	})
	pkg := func(dir string, files ...string) string {
		return pkgJSON(t, typedPkg{ImportPath: testMod + "/" + dir, Dir: filepath.Join(root, dir), CompiledGoFiles: files})
	}
	for name, tc := range map[string]struct {
		out     string
		listErr error
		want    string
	}{
		"go list fails":  {"", errors.New("boom"), "buildcheck: boom"},
		"bad json":       {`{"ImportPath": `, nil, "buildcheck: darwin/arm64: decode go list output"},
		"no module pkg":  {`{"ImportPath": "fmt"}`, nil, "go list listed no package of " + testMod},
		"missing file":   {pkg("bad", "gone.go"), nil, "gone.go"},
		"syntax error":   {pkg("syntax", "syn.go"), nil, "syn.go"},
		"type error":     {pkg("bad", "bad.go"), nil, "type-check " + testMod + "/bad"},
		"no export data": {pkg("imp", "imp.go"), nil, "no export data for fmt"},
	} {
		t.Run(name, func(t *testing.T) {
			scriptGoListTyped(t, tc.out, tc.listErr)
			if _, err := CheckErrors(root); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// A compiled file outside the package directory (cgo's own output, in
// the build cache) is checked but never reported.
func TestErrDropOutsideDir(t *testing.T) {
	root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n", "x/doc.go": "package x\n"})
	cache := writeFiles(t, map[string]string{"gen.go": "package x\n\nfunc f() error { return nil }\n\nfunc G() { f() }\n"})
	scriptGoListTyped(t, pkgJSON(t, typedPkg{ImportPath: testMod + "/x", Dir: filepath.Join(root, "x"),
		CompiledGoFiles: []string{"doc.go", filepath.Join(cache, "gen.go")}}), nil)
	vs, err := CheckErrors(root)
	if err != nil || len(vs) != 0 {
		t.Fatalf("got %v, %v", vs, err)
	}
}

// The root package of a module is reported by file name alone.
func TestErrDropRootPackage(t *testing.T) {
	root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n",
		"r.go": "package r\n\nfunc f() error { return nil }\n\nfunc G() { f() }\n"})
	scriptGoListTyped(t, pkgJSON(t, typedPkg{ImportPath: testMod, Dir: root, CompiledGoFiles: []string{"r.go"}}), nil)
	vs, err := CheckErrors(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := positions(vs, RuleErrDrop); !slices.Equal(got, []string{"r.go:5"}) {
		t.Fatalf("got %v", vs)
	}
}
