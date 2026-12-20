package buildcheck

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// markedLines returns "file:line" for every line of the root-relative
// files that contains marker, the fixture's own record of what must be
// flagged.
func markedLines(t *testing.T, root, marker string, files ...string) []string {
	t.Helper()
	var want []string
	for _, rel := range files {
		fh, err := os.Open(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for n := 1; sc.Scan(); n++ {
			if strings.Contains(sc.Text(), marker) {
				want = append(want, rel+":"+strconv.Itoa(n))
			}
		}
		fh.Close()
	}
	slices.Sort(want)
	return want
}

// positions returns the sorted positions of the violations of rule.
func positions(vs []Violation, rule string) []string {
	var got []string
	for _, v := range vs {
		if v.Rule == rule {
			got = append(got, v.Pos)
		}
	}
	slices.Sort(got)
	return got
}

func checkSourceFixture(t *testing.T, name string) []Violation {
	t.Helper()
	vs, err := CheckSource(fixture("source", name))
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

func TestSourceFixtureDirs(t *testing.T) {
	assertFixtureDirs(t, "source", map[string]bool{"drop": true, "secretlog": true})
}

// DW-1.2: RuleDrop flags exactly the "bad" lines of the in-scope files:
// uncommented blank-assigned calls (an empty comment or one on the line
// above does not count, nor does a type declared only in a test file),
// calls through pkg.T, parenthesised funcs, instantiated generic funcs and
// methods. Commented calls, multi-line calls commented on either end,
// non-call right sides, declarations, and conversions to type literals,
// predeclared, package-local (other file, generated file, func-local,
// generic) types pass.
// Test, generated, testdata and out-of-scope (lab/) files are skipped.
func TestP5_DW_1_2_RuleDrop(t *testing.T) {
	root := fixture("source", "drop")
	vs := checkSourceFixture(t, "drop")
	got := positions(vs, RuleDrop)
	want := markedLines(t, root, "bad", "internal/kernel/d/d.go", "cmd/tool/main.go")
	// Exclude the header comment, the declarations of the bad* helpers and
	// the import alias: they mention "bad" but are not statements.
	want = slices.DeleteFunc(want, func(p string) bool {
		line := lineOf(t, root, p)
		return strings.HasPrefix(line, "func ") || strings.HasPrefix(line, "//") || strings.Contains(line, `bad "time"`)
	})
	if !slices.Equal(got, want) {
		t.Fatalf("RuleDrop positions\n got %v\nwant %v", got, want)
	}
	if len(want) != 14 {
		t.Fatalf("fixture drifted: %d marked lines, want 14", len(want))
	}
	if !strings.Contains(vs[0].Msg, "same-line comment") {
		t.Errorf("message %q does not say what to add", vs[0].Msg)
	}
}

// lineOf returns the text of the "file:line" position p under root.
func lineOf(t *testing.T, root, p string) string {
	t.Helper()
	i := strings.LastIndexByte(p, ':')
	data, err := os.ReadFile(filepath.Join(root, p[:i]))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	n, err := strconv.Atoi(p[i+1:])
	if err != nil {
		t.Fatal(err)
	}
	return lines[n-1]
}

// DW-1.3: RuleSecretLog flags exactly the "want" lines: AuthKey,
// *Private(), meshKey and priv*/ *Priv names in the arguments of every
// logging and formatting callee, in funcs, methods (plain, pointer and
// generic receivers) and package-level vars. It does not flag
// ShortString, IsPrivate, string literals, AuthKeyID, non-log callees, a
// _test.go file's t.Fatalf of an auth key, a generated file, or the
// allowlisted wgdevice renderFull (while another func of that file is
// flagged).
func TestP5_DW_1_3_RuleSecretLog(t *testing.T) {
	root := fixture("source", "secretlog")
	got := positions(checkSourceFixture(t, "secretlog"), RuleSecretLog)
	want := markedLines(t, root, "// want",
		"internal/server/s/s.go", "internal/node/adapters/wgdevice/wgdevice.go", "cmd/tool/main.go")
	if !slices.Equal(got, want) {
		t.Fatalf("RuleSecretLog positions\n got %v\nwant %v", got, want)
	}
	if len(want) != 18 {
		t.Fatalf("fixture drifted: %d marked lines, want 18", len(want))
	}
}

func TestP5_DW_1_3_AllowlistReasons(t *testing.T) {
	for key, reason := range secretLogAllowlist {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("allowlist entry %s has no reason", key)
		}
		if !strings.Contains(key, ".go:") {
			t.Errorf("allowlist key %s is not file:func", key)
		}
	}
}

// Every allowlist entry still matches a hit in the real tree, so a stale
// row cannot hide a future leak in a renamed func.
func TestP5_DW_1_3_AllowlistEntriesUsed(t *testing.T) {
	_, files, err := load(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, f := range files {
		for _, h := range secretLogs(f) {
			used[h.key] = true
		}
	}
	for key := range secretLogAllowlist {
		if !used[key] {
			t.Errorf("allowlist entry %s matches no hit; remove it", key)
		}
	}
}

// declName keys every declaration shape the parser accepts.
func TestDeclName(t *testing.T) {
	src := `package p
var v = 1
func F() {}
func (T) A() {}
func (*T) B() {}
func (t (T)) C() {}
func (t T[K]) D() {}
func (t *T[K, V]) E() {}
`
	f, err := parser.ParseFile(token.NewFileSet(), "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range f.Decls {
		got = append(got, declName(d))
	}
	want := []string{"", "F", "T.A", "T.B", "T.C", "T.D", "T.E"}
	if !slices.Equal(got, want) {
		t.Fatalf("declName = %q, want %q", got, want)
	}
}

func TestIsType(t *testing.T) {
	expr := func(s string) ast.Expr {
		e, err := parser.ParseExpr(s)
		if err != nil {
			t.Fatal(err)
		}
		return e.(*ast.CallExpr).Fun
	}
	local := map[string]bool{"T": true}
	for src, want := range map[string]bool{
		"T(x)": true, "int(x)": true, "[]byte(s)": true, "(*T)(nil)": true, "(T)(x)": true,
		"T[int](x)": true, "T[int, string](x)": true, "map[K]V(m)": true, "chan int(c)": true,
		"(func())(f)": true, "interface{}(x)": true, "struct{}(x)": true, "[2]int(a)": true,
		"f(x)": false, "pkg.T(x)": false, "(f)(x)": false, "f[int](x)": false, "x.m()": false,
		"func() {}()": false,
	} {
		if got := isType(expr(src), local); got != want {
			t.Errorf("isType(%s) = %v, want %v", src, got, want)
		}
	}
}

func TestCheckSourceErrors(t *testing.T) {
	if _, err := CheckSource(t.TempDir()); err == nil {
		t.Fatal("CheckSource without go.mod: no error")
	}
}
