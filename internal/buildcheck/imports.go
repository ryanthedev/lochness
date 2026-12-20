package buildcheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// kind classifies a package's architectural layer for import-boundary checks.
type kind int

const (
	kindPure          kind = iota + 1 // kernel/**, */core/**, pure helpers
	kindSupport                       // supportPkgs: core or kernel test-support packages
	kindServerAdapter                 // server/adapters/<x>/**
	kindNodeAdapter                   // node/adapters/<x>/**
	kindPlatform                      // platform/**
	kindCLI                           // cli/**
	kindCmdServer                     // cmd/lochness-server
	kindCmdNode                       // cmd/lochnessd
	kindCmdIOS                        // cmd/lochness-ios: the cgo shim of the iOS framework
	kindNodeBridge                    // node/nebridge/**: the iOS node composition library
	kindCmdCLI                        // cmd/lochness
	kindSpawner                       // internal/spawner
	kindCmdSpawner                    // cmd/lochness-spawner
	kindCmdLab                        // cmd/labnat, cmd/labstun, cmd/labdns
	kindE2E                           // e2e/**
	kindBuildcheck                    // buildcheck/**
)

// class is a package's row plus the subtree it counts as its own (a core
// root, an adapter directory, ...).
type class struct {
	kind kind
	own  string
}

// under reports whether the slash path p is dir or inside it.
func under(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// pureHelpers are pure packages that live under node/adapters.
var pureHelpers = []string{
	"internal/node/adapters/connmgr/pathsel",
	"internal/node/adapters/packetfilter/match",
}

// supportPkgs are the test-support packages of the cores and the kernel,
// each with the tree it may import besides the kernel (its core, or the
// kernel itself). They are listed by name rather than matched by a "test"
// suffix so that a subpackage such as "latest" is not silently made
// test-only. A new support package needs a row here.
var supportPkgs = []struct{ pkg, own string }{
	{"internal/server/core/storetest", "internal/server/core"},
	{"internal/kernel/logtest", "internal/kernel"},
}

// classify maps a package directory (slash path relative to the module
// root) to its row. ok is false when no row matches.
func classify(dir string) (c class, ok bool) {
	for _, s := range supportPkgs {
		if under(dir, s.pkg) {
			return class{kindSupport, s.own}, true
		}
	}
	for _, h := range pureHelpers {
		if under(dir, h) {
			return class{kindPure, h}, true
		}
	}
	for _, core := range []string{"internal/server/core", "internal/node/core"} {
		if under(dir, core) {
			return class{kindPure, core}, true
		}
	}
	for _, a := range []struct {
		base string
		kind kind
	}{{"internal/server/adapters", kindServerAdapter}, {"internal/node/adapters", kindNodeAdapter}} {
		if rest, found := strings.CutPrefix(dir, a.base+"/"); found {
			x, _, _ := strings.Cut(rest, "/")
			return class{a.kind, a.base + "/" + x}, true
		}
	}
	for _, r := range []class{
		{kindPure, "internal/kernel"},
		{kindPlatform, "internal/platform"},
		{kindCLI, "internal/cli"},
		{kindE2E, "internal/e2e"},
		{kindBuildcheck, "internal/buildcheck"},
		{kindCmdServer, "cmd/lochness-server"},
		{kindCmdNode, "cmd/lochnessd"},
		{kindCmdIOS, "cmd/lochness-ios"},
		{kindNodeBridge, nebridge},
		{kindCmdCLI, "cmd/lochness"},
		{kindSpawner, "internal/spawner"},
		{kindCmdSpawner, "cmd/lochness-spawner"},
		{kindCmdLab, "cmd/labnat"},
		{kindCmdLab, "cmd/labstun"},
		{kindCmdLab, "cmd/labdns"},
	} {
		if under(dir, r.own) {
			return r, true
		}
	}
	return class{}, false
}

// pureStd is the stdlib set cores and the kernel may import.
var pureStd = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`bytes cmp context crypto/sha256 crypto/subtle encoding/base32
		encoding/base64 encoding/binary encoding/hex encoding/json errors fmt io iter
		log/slog maps math math/bits net/netip slices sort strconv strings sync
		sync/atomic time unicode unicode/utf8 container/heap container/list container/ring`) {
		pureStd[p] = true
	}
}

// stdAllowed reports whether a file of class c may import the stdlib
// package imp.
func stdAllowed(c class, imp string, test bool) bool {
	switch c.kind {
	case kindPure:
		return pureStd[imp] || test && (imp == "testing" || imp == "testing/synctest")
	case kindSupport:
		return pureStd[imp] || imp == "testing" || test && imp == "testing/synctest"
	}
	return true
}

// nebridge composes a node for iOS; only cmd/lochness-ios and e2e may
// import it.
const nebridge = "internal/node/nebridge"

// internalAllowed reports whether a package of class c may import the
// module package imp (slash path relative to the module root).
func internalAllowed(c class, imp string) bool {
	anyOf := func(dirs ...string) bool {
		return slices.ContainsFunc(dirs, func(d string) bool { return under(imp, d) })
	}
	const kernel, platform = "internal/kernel", "internal/platform"
	switch c.kind {
	case kindPure, kindSupport:
		return anyOf(c.own, kernel)
	case kindServerAdapter:
		return anyOf(c.own, "internal/server/core", kernel, platform)
	case kindNodeAdapter:
		return anyOf(c.own, "internal/node/core", kernel, platform)
	case kindPlatform:
		return anyOf(kernel, platform)
	case kindCLI:
		return anyOf(c.own, kernel, platform)
	case kindCmdServer:
		return anyOf(c.own, "internal/server", kernel, platform)
	case kindCmdNode:
		return anyOf(c.own, "internal/node", kernel, platform) && !under(imp, nebridge)
	case kindCmdIOS:
		return anyOf(c.own, nebridge, kernel, platform)
	case kindNodeBridge:
		return anyOf("internal/node", kernel, platform)
	case kindCmdCLI:
		return anyOf(c.own, "internal/cli", kernel, platform)
	case kindSpawner:
		return anyOf(c.own, kernel, platform)
	case kindCmdSpawner:
		return anyOf(c.own, "internal/spawner", kernel, platform)
	case kindE2E:
		return true
	case kindBuildcheck:
		return anyOf(c.own)
	}
	return false // kindCmdLab: no internal packages
}

// platformSupportPkgs are platform packages for tests only: they follow
// the platform row's import rules (crypto, net, ...) but import "testing"
// from non-test files, so only _test.go files (and e2e) may import them.
var platformSupportPkgs = []string{"internal/platform/tlstest"}

// testOnly reports whether imp (relative to the module root) is a core,
// kernel or platform test-support package, importable only from _test.go
// files. (The e2e harness is test-only too, but no row other than e2e itself
// may import it, which internalAllowed already enforces.)
func testOnly(imp string) bool {
	c, ok := classify(imp)
	return ok && (c.kind == kindSupport || slices.ContainsFunc(platformSupportPkgs, func(d string) bool { return under(imp, d) }))
}

// wallClock lists the banned wall-clock functions per package.
var wallClock = map[string]map[string]bool{
	"time":    set("Now Since Until Sleep After AfterFunc NewTimer NewTicker Tick"),
	"context": set("WithTimeout WithDeadline WithTimeoutCause WithDeadlineCause"),
}

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

// allowEntry is a row of the third-party allowlist. A pkg ending in "/..."
// matches that path and everything below it; otherwise the match is exact.
type allowEntry struct {
	pkg       string
	importers []string // package subtrees allowed to import pkg
}

var keyImporters = []string{"internal/platform", "internal/server/adapters", "internal/node/adapters",
	"cmd/lochness-server", "cmd/lochnessd", "internal/e2e", nebridge, cmdIOS}

const (
	connmgr   = "internal/node/adapters/connmgr"
	sshserver = "internal/node/adapters/sshserver"
	cmdIOS    = "cmd/lochness-ios"
)

var allowlist = []allowEntry{
	{"tailscale.com/types/key", keyImporters},
	{"go4.org/mem/...", keyImporters},
	{"tailscale.com/derp", []string{connmgr, "internal/server/adapters/derprelay"}},
	{"tailscale.com/derp/derpserver", []string{"internal/server/adapters/derprelay"}},
	{"tailscale.com/disco", []string{connmgr}},
	{"tailscale.com/net/stun", []string{connmgr, "internal/server/adapters/stunserver", "cmd/labnat", "cmd/labstun"}},
	{"golang.org/x/crypto/curve25519", []string{"internal/platform/noise"}},
	{"golang.org/x/crypto/chacha20poly1305", []string{"internal/platform/noise"}},
	{"golang.org/x/crypto/blake2s", []string{"internal/platform/noise"}},
	{"golang.org/x/crypto/hkdf", []string{"internal/platform/noise"}},
	{"golang.zx2c4.com/wireguard/...", []string{"internal/node/adapters/wgdevice", connmgr, "internal/node/adapters/packetfilter", "internal/e2e", nebridge, cmdIOS}},
	{"gvisor.dev/gvisor/...", []string{"internal/node/adapters/wgdevice/netstackdev", "internal/node/adapters/servicestack", "internal/e2e"}},
	{"modernc.org/sqlite/...", []string{"internal/server/adapters/sqlite"}},
	{"golang.org/x/sys/...", []string{"internal/node/adapters", "internal/platform/atomicfs", "internal/platform/bypass", "cmd/labnat", "cmd/labstun"}},
	{"golang.org/x/time/rate", []string{"internal/server/adapters/httpapi"}},
	{"golang.org/x/net/...", []string{connmgr, "internal/node/adapters/linkmon", "internal/node/adapters/dns", "internal/e2e"}},
	{"github.com/google/licensecheck/...", []string{"internal/buildcheck"}},
	// Mesh SSH (plan 8): the server and its PTYs in sshserver only; e2e
	// drives it with an SSH client (DW-4.1), as it does gVisor.
	{"golang.org/x/crypto/ssh", []string{sshserver, "internal/e2e"}},
	{"github.com/creack/pty", []string{sshserver}},
	// Everything else, notably github.com/tailscale/wireguard-go, any other
	// tailscale.com package and github.com/flynn/noise, has no importers.
}

func (e allowEntry) matches(imp string) bool {
	if base, ok := strings.CutSuffix(e.pkg, "/..."); ok {
		return under(imp, base)
	}
	return imp == e.pkg
}

// srcFile is one parsed .go file of the tree.
type srcFile struct {
	rel  string // slash path relative to the module root
	dir  string // its package directory
	test bool
	fset *token.FileSet
	ast  *ast.File
}

func (f srcFile) pos(p token.Pos) string {
	return fmt.Sprintf("%s:%d", f.rel, f.fset.Position(p).Line)
}

// load parses every file GoFiles lists, ignoring build constraints.
func load(root string) (modPath string, files []srcFile, err error) {
	if modPath, err = ModulePath(root); err != nil {
		return "", nil, err
	}
	rels, err := GoFiles(root)
	if err != nil {
		return "", nil, err
	}
	fset := token.NewFileSet()
	for _, rel := range rels {
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return "", nil, fmt.Errorf("buildcheck: %w", err)
		}
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			return "", nil, fmt.Errorf("buildcheck: %w", err)
		}
		files = append(files, srcFile{rel, path.Dir(rel), strings.HasSuffix(rel, "_test.go"), fset, f})
	}
	return modPath, files, nil
}

// importPath returns the unquoted path of an import spec. The parser has
// already validated the literal, so Unquote cannot fail.
func importPath(s *ast.ImportSpec) string {
	p, _ := strconv.Unquote(s.Path.Value) // drop: the parser has already validated the literal
	return p
}

// isStd reports whether imp is a standard-library path: its first element
// has no dot.
func isStd(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return !strings.Contains(first, ".")
}

// CheckBoundaries applies the import-rules table to the module rooted at
// root: every package path must match a row; stdlib and module-internal
// imports must be allowed for that row; import "C" (cgo) only in
// cmd/lochness-ios; test-support packages (supportPkgs)
// and e2e are importable only from _test.go files; cores and the kernel may not read
// the wall clock in non-test files. Third-party imports are left to
// CheckThirdParty.
func CheckBoundaries(root string) ([]Violation, error) {
	modPath, files, err := load(root)
	if err != nil {
		return nil, err
	}
	var vs []Violation
	unmatched := map[string]bool{}
	for _, f := range files {
		c, ok := classify(f.dir)
		if !ok {
			if !unmatched[f.dir] {
				unmatched[f.dir] = true
				vs = append(vs, Violation{f.rel, RuleUnmatched, fmt.Sprintf(
					"package %s matches no row of the import table; add a row before adding the folder", f.dir)})
			}
			continue
		}
		for _, s := range f.ast.Imports {
			imp := importPath(s)
			rel, internal := strings.CutPrefix(imp, modPath+"/")
			switch {
			case imp == "C" && c.kind != kindCmdIOS:
				vs = append(vs, Violation{f.pos(s.Pos()), RuleCgo, fmt.Sprintf(
					`%s may not import "C": cgo is allowed only in %s, the iOS framework's shim`, f.dir, cmdIOS)})
			case internal && !internalAllowed(c, rel):
				vs = append(vs, Violation{f.pos(s.Pos()), RuleImport, fmt.Sprintf("%s may not import %s", f.dir, rel)})
			case internal && !f.test && c.kind != kindE2E && testOnly(rel):
				vs = append(vs, Violation{f.pos(s.Pos()), RuleTestOnly, fmt.Sprintf(
					"%s is a test-support package; import it only from _test.go files", rel)})
			case !internal && isStd(imp) && !stdAllowed(c, imp, f.test):
				vs = append(vs, Violation{f.pos(s.Pos()), RuleImport, fmt.Sprintf("%s may not import %s", f.dir, imp)})
			}
		}
		if (c.kind == kindPure || c.kind == kindSupport) && !f.test {
			vs = append(vs, wallClockUses(f)...)
		}
	}
	return vs, nil
}

// wallClockUses finds references (calls or values) to banned wall-clock
// functions, resolving import aliases; a dot-import of time or context is
// itself a violation because its uses cannot be told apart.
func wallClockUses(f srcFile) []Violation {
	var vs []Violation
	names := map[string]string{} // local import name -> package path
	for _, s := range f.ast.Imports {
		p := importPath(s)
		if wallClock[p] == nil {
			continue
		}
		name := p
		if s.Name != nil {
			name = s.Name.Name
		}
		switch name {
		case "_":
		case ".":
			vs = append(vs, Violation{f.pos(s.Pos()), RuleWallClock, fmt.Sprintf(
				"dot-import of %q in a core hides wall-clock calls", p)})
		default:
			names[name] = p
		}
	}
	ast.Inspect(f.ast, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && wallClock[names[id.Name]][sel.Sel.Name] {
			vs = append(vs, Violation{f.pos(sel.Pos()), RuleWallClock, fmt.Sprintf(
				"%s.%s reads the wall clock; use the caller's ctx or a kernel/clock Clock", names[id.Name], sel.Sel.Name)})
		}
		return true
	})
	return vs
}

// CheckThirdParty applies the per-importer third-party allowlist to every
// direct import of the module rooted at root. Packages that match no row
// are reported by CheckBoundaries, not here.
func CheckThirdParty(root string) ([]Violation, error) {
	modPath, files, err := load(root)
	if err != nil {
		return nil, err
	}
	var vs []Violation
	for _, f := range files {
		c, ok := classify(f.dir)
		if !ok {
			continue
		}
		for _, s := range f.ast.Imports {
			imp := importPath(s)
			if imp == modPath || strings.HasPrefix(imp, modPath+"/") || isStd(imp) {
				continue
			}
			if msg := allowlistProblem(c, f.dir, imp); msg != "" {
				vs = append(vs, Violation{f.pos(s.Pos()), RuleAllowlist, msg})
			}
		}
	}
	return vs, nil
}

// allowlistProblem explains why dir, of class c, may not import the
// third-party package imp, or returns "" when it may. Packages under the
// core rules (cores, kernel, pure helpers, support packages) may import no
// third-party package at all, test files included, even where an
// allowlist row names a subtree that contains them (connmgr/pathsel sits
// under connmgr's rows).
func allowlistProblem(c class, dir, imp string) string {
	if c.kind == kindPure || c.kind == kindSupport {
		return fmt.Sprintf("%s follows the core rules and may not import the third-party package %s", dir, imp)
	}
	var allowed []string
	for _, e := range allowlist {
		if !e.matches(imp) {
			continue
		}
		if slices.ContainsFunc(e.importers, func(d string) bool { return under(dir, d) }) {
			return ""
		}
		allowed = append(allowed, e.importers...)
	}
	if allowed == nil {
		return fmt.Sprintf("%s imports %s, which is not on the third-party allowlist", dir, imp)
	}
	return fmt.Sprintf("%s imports %s, which only %s may import", dir, imp, strings.Join(allowed, ", "))
}
