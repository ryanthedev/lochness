package buildcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// iosBannedImports are the packages no file built for GOOS=ios may import:
// os/exec returns ENOSYS there ($GOROOT/src/syscall/exec_libc2.go), and
// route sockets are the desktop link monitor's.
var iosBannedImports = []string{"os/exec", "golang.org/x/net/route"}

// iosBannedPkgs are the subtrees that must not reach the iOS link graph,
// each with the reason (plan 4 Constraints). Module-internal ones are
// relative to the module root.
var iosBannedPkgs = []struct {
	pkg, why string
	internal bool
}{
	{"gvisor.dev/gvisor", "the userspace netstack would not fit the extension's memory", false},
	{"modernc.org/sqlite", "it is the server's store", false},
	{"internal/server", "it is the server", true},
	{"internal/cli", "it is the desktop CLI", true},
	{"internal/e2e", "it is the test harness", true},
	{"internal/node/adapters/osrouter", "it is a desktop adapter", true},
	{"internal/node/adapters/linkmon", "it is a desktop adapter", true},
	{"internal/node/adapters/ipc", "it is a desktop adapter", true},
	{"internal/node/adapters/service", "it is a desktop adapter", true},
	{"internal/node/adapters/staticpeers", "it is a desktop adapter", true},
	{"internal/node/adapters/dns/osdns", "it is the desktop OS resolver configuration (os/exec; iOS renders NEDNSSettings)", true},
	{"internal/node/adapters/servicestack", "it is the desktop's in-tunnel TCP services, on gVisor (SSH: plan 8)", true},
	{"internal/node/adapters/sshserver", "it is the desktop's mesh SSH server (plan 8): it starts shells as local users", true},
}

// buildContext is the context CheckMacOnlyTags matches files with, for
// goos on arm64 with cgo on: Go's own file-name and //go:build rules
// (GOOS=ios also selects _darwin.go files and the darwin tag).
func buildContext(goos string) build.Context {
	c := build.Default
	c.GOOS, c.GOARCH, c.CgoEnabled = goos, "arm64", true
	return c
}

// CheckMacOnlyTags finds darwin-specific files (built for GOOS=darwin but
// not for GOOS=linux) that are also built for GOOS=ios and import
// os/exec or golang.org/x/net/route: such a file needs
// //go:build darwin && !ios. Test files are skipped; files built on both
// desktops (a portable command runner) are left to CheckIOSGraph, which
// fails only if they reach the iOS graph.
func CheckMacOnlyTags(root string) ([]Violation, error) {
	_, files, err := load(root)
	if err != nil {
		return nil, err
	}
	contexts := []build.Context{buildContext("darwin"), buildContext("linux"), buildContext("ios")}
	var vs []Violation
	for _, f := range files {
		if f.test {
			continue
		}
		dir, name := filepath.Join(root, filepath.FromSlash(f.dir)), path.Base(f.rel)
		sel := make([]bool, 3)
		for i, c := range contexts {
			if sel[i], err = c.MatchFile(dir, name); err != nil {
				return nil, fmt.Errorf("buildcheck: %s: %w", f.rel, err)
			}
		}
		if !sel[0] || sel[1] || !sel[2] {
			continue
		}
		for _, s := range f.ast.Imports {
			if imp := importPath(s); slices.Contains(iosBannedImports, imp) {
				vs = append(vs, Violation{f.pos(s.Pos()), RuleMacOnly, fmt.Sprintf(
					"%s is darwin-only but also built for GOOS=ios, and imports %s: add //go:build darwin && !ios", f.rel, imp)})
			}
		}
	}
	return vs, nil
}

// listedPkg is the part of `go list -json` output the iOS graph check needs.
type listedPkg struct {
	ImportPath, Dir   string
	GoFiles, CgoFiles []string
}

// CheckIOSGraph lists the GOOS=ios GOARCH=arm64 (cgo on) dependency graph
// of cmd/lochness-ios and reports every package of iosBannedPkgs in it and
// every file of a module package built into it that imports a package of
// iosBannedImports (standard and third-party packages are not read). ran
// is false, with no error, while cmd/lochness-ios does not exist; a listing
// with no packages is an error.
func CheckIOSGraph(root string) (vs []Violation, ran bool, err error) {
	modPath, err := ModulePath(root)
	if err != nil {
		return nil, false, err
	}
	dir := filepath.Join(root, filepath.FromSlash(cmdIOS))
	switch _, err := os.Stat(dir); {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("buildcheck: %w", err)
	}
	out, err := goList(dir, "ios", "arm64", true)
	if err != nil {
		return nil, false, fmt.Errorf("buildcheck: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	for n := 0; ; n++ {
		var p listedPkg
		if err := dec.Decode(&p); err == io.EOF && n == 0 {
			// go list matched nothing (every file excluded for ios/arm64):
			// a graph with no packages would pass vacuously.
			return nil, false, fmt.Errorf("buildcheck: go list (ios/arm64) in %s listed no packages: are all its files excluded for GOOS=ios?", cmdIOS)
		} else if err == io.EOF {
			return vs, true, nil
		} else if err != nil {
			return nil, false, fmt.Errorf("buildcheck: decode go list output: %w", err)
		}
		name := p.ImportPath
		rel, internal := strings.CutPrefix(name, modPath+"/")
		if internal {
			name = rel
		}
		for _, b := range iosBannedPkgs {
			if b.internal == internal && under(name, b.pkg) {
				vs = append(vs, Violation{p.ImportPath, RuleIOSGraph, fmt.Sprintf(
					"the iOS graph of %s contains %s: %s", cmdIOS, p.ImportPath, b.why)})
			}
		}
		if internal {
			fvs, err := iosFileImports(p, rel)
			if err != nil {
				return nil, false, err
			}
			vs = append(vs, fvs...)
		}
	}
}

// iosFileImports reads the imports of p's files built for iOS (go list
// lists only those) and reports the banned ones at rel/<file>:<line>.
func iosFileImports(p listedPkg, rel string) ([]Violation, error) {
	var vs []Violation
	fset := token.NewFileSet()
	for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
		f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("buildcheck: %w", err)
		}
		for _, s := range f.Imports {
			if imp := importPath(s); slices.Contains(iosBannedImports, imp) {
				file := path.Join(rel, name)
				vs = append(vs, Violation{fmt.Sprintf("%s:%d", file, fset.Position(s.Pos()).Line), RuleIOSGraph, fmt.Sprintf(
					"%s is built into the iOS graph of %s and imports %s", file, cmdIOS, imp)})
			}
		}
	}
	return vs, nil
}
