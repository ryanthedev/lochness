package buildcheck

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Plan 4 DW-1.2: a darwin-only file also built for iOS may not import
// os/exec or x/net/route: (a) a _darwin.go name, (b) //go:build darwin.
// The ok fixture passes: (c) the same files with darwin && !ios, (d) an
// untagged file, (e) a _linux.go file, a darwin test file, and a darwin
// file importing neither.
func TestMacOnlyTags_DW_1_2_Fixtures(t *testing.T) {
	vs, err := CheckMacOnlyTags(fixture("macos", "ok"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
	cases := map[string]struct{ file, imp string }{
		"darwin-name-exec": {"internal/node/adapters/x/foo_darwin.go", "os/exec"},
		"darwin-tag-route": {"internal/node/adapters/x/x.go", "golang.org/x/net/route"},
	}
	names := map[string]bool{"ok": true}
	for name, want := range cases {
		names[name] = true
		t.Run(name, func(t *testing.T) {
			vs, err := CheckMacOnlyTags(fixture("macos", name))
			if err != nil {
				t.Fatal(err)
			}
			wantOne(t, vs, RuleMacOnly, want.file)
			if !strings.Contains(vs[0].Msg, "imports "+want.imp+": add //go:build darwin && !ios") {
				t.Fatalf("message %q", vs[0].Msg)
			}
		})
	}
	assertFixtureDirs(t, "macos", names)
}

// Plan 4 DW-1.2: the real tree passes (linkmon's PF_ROUTE file is
// darwin && !ios; license.go's untagged os/exec is not darwin-only).
func TestMacOnlyTags(t *testing.T) {
	vs, err := CheckMacOnlyTags(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

func TestMacOnlyTagsErrors(t *testing.T) {
	if _, err := CheckMacOnlyTags(t.TempDir()); err == nil {
		t.Error("no error without go.mod")
	}
	root := writeFiles(t, map[string]string{
		"go.mod":        "module example.com/m\n",
		"cmd/x/x.go":    "//go:build darwin &&\n\npackage main\n",
		"cmd/x/x_ok.go": "package main\n",
	})
	if _, err := CheckMacOnlyTags(root); err == nil || !strings.Contains(err.Error(), "cmd/x/x.go") {
		t.Fatalf("malformed //go:build: err = %v", err)
	}
}

// writeFiles makes a temporary tree of files (slash paths -> content).
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type goListCall struct {
	dir, goos, goarch string
	cgo               bool
}

// scriptGoList replaces goList with one that records its calls and
// returns out, err.
func scriptGoList(t *testing.T, out string, err error) *[]goListCall {
	t.Helper()
	var calls []goListCall
	saved := goList
	goList = func(dir, goos, goarch string, cgo bool) ([]byte, error) {
		calls = append(calls, goListCall{dir, goos, goarch, cgo})
		return []byte(out), err
	}
	t.Cleanup(func() { goList = saved })
	return &calls
}

const testMod = "github.com/ryanthedev/lochness"

// iosRoot is a module root with an (empty) cmd/lochness-ios.
func iosRoot(t *testing.T) string {
	t.Helper()
	return writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n", "cmd/lochness-ios/doc.go": "package main\n"})
}

// Plan 4 DW-1.3: with a scripted go list, each forbidden package or an
// iOS-built module file importing os/exec fails; go list runs in
// cmd/lochness-ios for ios/arm64 with cgo on.
func TestIOSGraph_DW_1_3_Scripted(t *testing.T) {
	src := writeFiles(t, map[string]string{"x.go": "package x\n\nimport (\n\t\"fmt\"\n\t\"os/exec\"\n)\n"})
	cases := map[string]struct{ pkg, pos string }{
		"gvisor":   {`{"ImportPath": "gvisor.dev/gvisor/pkg/tcpip"}`, "gvisor.dev/gvisor/pkg/tcpip"},
		"sqlite":   {`{"ImportPath": "modernc.org/sqlite"}`, "modernc.org/sqlite"},
		"server":   {`{"ImportPath": "` + testMod + `/internal/server/core"}`, testMod + "/internal/server/core"},
		"osrouter": {`{"ImportPath": "` + testMod + `/internal/node/adapters/osrouter"}`, testMod + "/internal/node/adapters/osrouter"},
		// Plan 8 DW-1.4: the in-tunnel TCP services stay on the desktop.
		"servicestack": {`{"ImportPath": "` + testMod + `/internal/node/adapters/servicestack"}`, testMod + "/internal/node/adapters/servicestack"},
		"exec file": {`{"ImportPath": "` + testMod + `/internal/node/nebridge", "Dir": "` + src + `", "GoFiles": ["x.go"]}`,
			"internal/node/nebridge/x.go:5"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			root := iosRoot(t)
			calls := scriptGoList(t, `{"ImportPath": "fmt"}`+tc.pkg, nil)
			vs, ran, err := CheckIOSGraph(root)
			if err != nil || !ran {
				t.Fatalf("CheckIOSGraph: ran %v, %v", ran, err)
			}
			if len(vs) != 1 || vs[0].Rule != RuleIOSGraph || vs[0].Pos != tc.pos {
				t.Fatalf("got %v, want one [%s] at %s", vs, RuleIOSGraph, tc.pos)
			}
			want := goListCall{filepath.Join(root, "cmd", "lochness-ios"), "ios", "arm64", true}
			if !slices.Equal(*calls, []goListCall{want}) {
				t.Fatalf("go list calls %v, want [%v]", *calls, want)
			}
		})
	}
}

// Plan 4 DW-1.3: a clean list passes: std packages (os/exec itself
// included), third-party packages (their files are never read), allowed
// module packages, and cgo files that import neither banned package.
func TestIOSGraph_DW_1_3_Clean(t *testing.T) {
	src := writeFiles(t, map[string]string{"a.go": "package a\n\nimport \"os\"\n", "c.go": "package a\n\nimport \"C\"\n"})
	scriptGoList(t, `{"ImportPath": "os/exec", "Dir": "/nonexistent", "GoFiles": ["exec.go"]}
		{"ImportPath": "golang.zx2c4.com/wireguard/device", "Dir": "/nonexistent", "GoFiles": ["d.go"]}
		{"ImportPath": "`+testMod+`/internal/node/core", "Dir": "`+src+`", "GoFiles": ["a.go"], "CgoFiles": ["c.go"]}
		{"ImportPath": "`+testMod+`/internal/server2"}`, nil)
	vs, ran, err := CheckIOSGraph(iosRoot(t))
	if err != nil || !ran || len(vs) != 0 {
		t.Fatalf("CheckIOSGraph = %v, ran %v, %v", vs, ran, err)
	}
}

// Plan 4 DW-1.3: on the real tree the check runs and passes. A tree
// without cmd/lochness-ios (it exists since plan 4 Phase 2) fails.
func TestIOSGraph(t *testing.T) {
	vs, ran, err := CheckIOSGraph(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("cmd/lochness-ios is missing: iOS graph not checked")
	}
	for _, v := range vs {
		t.Error(v)
	}
}

// Plan 4 DW-1.3: the real go list on a fixture whose cmd/lochness-ios has
// a cgo file, with CC pointing nowhere (listing needs no C toolchain):
// the forbidden osrouter, the shim's own os/exec import and nebridge's
// _darwin.go os/exec import are found; nebridge's darwin && !ios file
// (route) is not built for iOS and is not.
func TestIOSGraph_DW_1_3_Fixture(t *testing.T) {
	t.Setenv("GOPROXY", "off")
	t.Setenv("CC", "/nonexistent/cc")
	vs, ran, err := CheckIOSGraph(filepath.Join("testdata", "iosgraph", "forbidden"))
	if err != nil || !ran {
		t.Fatalf("CheckIOSGraph: ran %v, %v", ran, err)
	}
	var got []string
	for _, v := range vs {
		if v.Rule != RuleIOSGraph {
			t.Errorf("rule %s", v)
		}
		got = append(got, v.Pos)
	}
	slices.Sort(got)
	want := []string{"cmd/lochness-ios/main.go:7", testMod + "/internal/node/adapters/osrouter", "internal/node/nebridge/run_darwin.go:3"}
	if !slices.Equal(got, want) {
		t.Fatalf("violations at %v, want %v:\n%v", got, want, vs)
	}
}

func TestIOSGraphErrors(t *testing.T) {
	t.Run("no go.mod", func(t *testing.T) {
		if _, _, err := CheckIOSGraph(t.TempDir()); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("unstattable cmd", func(t *testing.T) {
		root := iosRoot(t)
		chmod(t, filepath.Join(root, "cmd"), 0)
		if _, _, err := CheckIOSGraph(root); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("go list fails", func(t *testing.T) {
		scriptGoList(t, "", os.ErrInvalid)
		if _, _, err := CheckIOSGraph(iosRoot(t)); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("no cmd/lochness-ios", func(t *testing.T) {
		calls := scriptGoList(t, "", os.ErrInvalid)
		root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n"})
		if vs, ran, err := CheckIOSGraph(root); err != nil || ran || vs != nil || len(*calls) != 0 {
			t.Fatalf("CheckIOSGraph = %v, %v, %v after %d go list calls; want not run", vs, ran, err, len(*calls))
		}
	})
	t.Run("no packages", func(t *testing.T) {
		scriptGoList(t, "", nil)
		if vs, ran, err := CheckIOSGraph(iosRoot(t)); err == nil || ran || vs != nil || !strings.Contains(err.Error(), "listed no packages") {
			t.Fatalf("CheckIOSGraph = %v, %v, %v; want a no-packages error", vs, ran, err)
		}
	})
	t.Run("real go list, all files excluded for ios", func(t *testing.T) {
		root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n", "cmd/lochness-ios/main.go": "//go:build !ios\n\npackage main\n\nfunc main() {}\n"})
		if _, _, err := CheckIOSGraph(root); err == nil || !strings.Contains(err.Error(), "listed no packages") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("bad output", func(t *testing.T) {
		scriptGoList(t, `{"ImportPath": `, nil)
		if _, _, err := CheckIOSGraph(iosRoot(t)); err == nil || !strings.Contains(err.Error(), "decode go list output") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unparsable file", func(t *testing.T) {
		src := writeFiles(t, map[string]string{"x.go": "package"})
		scriptGoList(t, `{"ImportPath": "`+testMod+`/internal/node/core", "Dir": "`+src+`", "GoFiles": ["x.go"]}`, nil)
		if _, _, err := CheckIOSGraph(iosRoot(t)); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("real go list fails", func(t *testing.T) {
		root := writeFiles(t, map[string]string{"go.mod": "module " + testMod + "\n", "cmd/lochness-ios/main.go": "package main\n\nimport _ \"example.com/missing\"\n"})
		t.Setenv("GOPROXY", "off")
		_, _, err := CheckIOSGraph(root)
		if err == nil || !strings.Contains(err.Error(), "go list (ios/arm64)") || !strings.Contains(err.Error(), "cgo true") {
			t.Fatalf("err = %v", err)
		}
	})
}

// Plan 4 DW-1.5: the license check lists every desktop platform with cgo
// off and ios/arm64 with cgo on, in the module root.
func TestP4_DW_1_5_LicensePlatforms(t *testing.T) {
	calls := scriptGoList(t, "", nil)
	if _, err := CheckLicenses("root", nil); err != nil {
		t.Fatal(err)
	}
	want := []goListCall{
		{"root", "darwin", "arm64", false}, {"root", "darwin", "amd64", false},
		{"root", "linux", "arm64", false}, {"root", "linux", "amd64", false},
		{"root", "ios", "arm64", true},
	}
	if !slices.Equal(*calls, want) {
		t.Fatalf("go list calls %v, want %v", *calls, want)
	}
}

// Plan 4 DW-1.5: goList's command carries the platform and the cgo
// setting in its environment, after (so overriding) the caller's.
func TestP4_DW_1_5_GoListCmdEnv(t *testing.T) {
	t.Setenv("CGO_ENABLED", "0")
	for _, cgo := range []bool{true, false} {
		cmd := goListCmd("d", "ios", "arm64", cgo)
		want := "CGO_ENABLED=0"
		if cgo {
			want = "CGO_ENABLED=1"
		}
		if got := cmd.Env[len(cmd.Env)-3:]; !slices.Equal(got, []string{"GOOS=ios", "GOARCH=arm64", want}) {
			t.Errorf("cgo %v: env tail %v", cgo, got)
		}
		if cmd.Dir != "d" || !slices.Equal(cmd.Args[1:], []string{"list", "-deps", "-json", "./..."}) {
			t.Errorf("cmd %v in %s", cmd.Args, cmd.Dir)
		}
	}
}
