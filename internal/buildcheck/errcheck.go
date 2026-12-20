package buildcheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// The typed errcheck (RuleErrDrop): no error result of a call may be
// silently dropped in a non-test file of the module. It type-checks each
// module package from source, with its imports read from the export data
// `go list -export` leaves in the build cache, once per errPlatforms entry.

// errPlatforms are the configurations CheckErrors type-checks, so files
// built only for one of them are read too: the desktop daemons (pure Go)
// and the iOS framework (a cgo c-archive). No file of the module is
// specific to an architecture.
// The ios pass (cgo on) needs Xcode's toolchain, so it runs only on a
// macOS host; elsewhere the darwin and linux passes still run.
var errPlatforms = errPlatformsFor(runtime.GOOS)

// errPlatformsFor is errPlatforms on a host running goos.
func errPlatformsFor(goos string) []platform {
	ps := []platform{{"darwin", "arm64", false}, {"linux", "arm64", false}}
	if goos == "darwin" {
		ps = append(ps, platform{"ios", "arm64", true})
	}
	return ps
}

// errCalleeAllowlist holds the callees whose error result may be dropped
// anywhere, each with the reason it never fails. A method is keyed by its
// receiver's type without the pointer ("bytes.Buffer.Write"), whether
// the receiver is concrete or an interface.
var errCalleeAllowlist = map[string]string{
	"strings.Builder.WriteString": "documented to always return a nil error",
	"crypto/rand.Read":            "documented to never return an error (it crashes the program instead)",
	// Closing a network connection or listener is teardown: its error only
	// says it was closed already or its descriptor was bad, and nothing is
	// left to act on. net.conn is the type TCPConn, UDPConn and UnixConn
	// get Close from.
	"net.Conn.Close":     "closing a network connection is teardown; its error leaves nothing to act on",
	"net.conn.Close":     "closing a network connection is teardown; its error leaves nothing to act on",
	"net.Listener.Close": "closing a listener is teardown; its error leaves nothing to act on",
	// A deadline setter fails only on a closed connection; the next Read or
	// Write then fails and returns the error that matters.
	"net.Conn.SetDeadline":                       "fails only on a closed connection, whose next Read or Write returns the error",
	"net.Conn.SetReadDeadline":                   "fails only on a closed connection, whose next Read returns the error",
	"net.Conn.SetWriteDeadline":                  "fails only on a closed connection, whose next Write returns the error",
	"tailscale.com/derp/derpserver.Server.Close": "always returns nil (derp/derpserver/derpserver.go)",
	"net/http.Server.Close":                      "closing a server is teardown: its error is a listener's Close error, which leaves nothing to act on",
	// The module's own network connections, closed as net.Conn is above.
	mod + "/internal/platform/noise.Conn.Close":                   "a network connection (it closes the one it wraps); see net.Conn.Close",
	mod + "/internal/server/adapters/derprelay.trackedConn.Close": "a network connection (it closes the one it wraps); see net.Conn.Close",
	mod + "/internal/node/adapters/connmgr/batchconn.Conn.Close":  "a UDP socket; see net.Conn.Close",
	mod + "/cmd/labstun.packetConn.Close":                         "a UDP socket; see net.Conn.Close",
	mod + "/cmd/labdns.packetConn.Close":                          "a UDP socket; see net.Conn.Close",
}

// mod is the module path the allowlists name the module's own types by.
const mod = "github.com/ryanthedev/lochness"

// errWriterAllowlist holds the writers a fmt.Fprint* call may drop the
// error of, keyed by the first argument's type without the pointer.
var errWriterAllowlist = map[string]string{
	"bytes.Buffer":    "its Write never returns an error",
	"strings.Builder": "its Write never returns an error",
	"bufio.Writer":    "its write errors are sticky: Flush returns them, and every caller checks Flush",
}

// errSiteAllowlist holds single sites, keyed "file:func" as
// secretLogAllowlist is, that may drop an error until their owner fixes
// them. A test checks that every entry still matches a real hit.
var errSiteAllowlist = map[string]string{}

// fprintFuncs are the fmt functions errWriterAllowlist applies to.
var fprintFuncs = set("fmt.Fprint fmt.Fprintf fmt.Fprintln")

// dropReason is the per-site exemption: a same-line `// drop: <reason>`
// comment on the statement's first or last line, the convention of
// docs/errors-and-logging.md.
var dropReason = regexp.MustCompile(`^//\s*drop:\s*\S`)

// errorType is the universe error interface.
var errorType = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

// typedPkg is the part of `go list -export -compiled -json` output
// CheckErrors needs.
type typedPkg struct {
	ImportPath, Dir, Export string
	CompiledGoFiles         []string
	ImportMap               map[string]string
}

// CheckErrors type-checks every package of the module rooted at root for
// each errPlatforms entry and reports, in non-test, non-generated files,
// every call with an error among its results that is used as a bare
// statement, deferred, started with go, or whose error is assigned to the
// blank identifier, unless the callee or writer is allowlisted, the site
// is in errSiteAllowlist, or the statement carries a `// drop: <reason>`
// comment. A site found on several platforms is reported once.
func CheckErrors(root string) ([]Violation, error) {
	vs, _, err := checkErrors(root)
	return vs, err
}

// errHit is one RuleErrDrop finding and its errSiteAllowlist key.
type errHit struct {
	key string // "file:func"
	v   Violation
}

// checkErrors is CheckErrors, also returning the keys of the three
// allowlists that matched a call.
func checkErrors(root string) (vs []Violation, used map[string]bool, err error) {
	modPath, err := ModulePath(root)
	if err != nil {
		return nil, nil, err
	}
	seen, used := map[string]bool{}, map[string]bool{}
	for _, p := range errPlatforms {
		out, err := goListTyped(root, p.goos, p.goarch, p.cgo)
		if err != nil {
			return nil, nil, fmt.Errorf("buildcheck: %w", err)
		}
		hits, err := platformErrHits(out, modPath, used)
		if err != nil {
			return nil, nil, fmt.Errorf("buildcheck: %s/%s: %w", p.goos, p.goarch, err)
		}
		for _, h := range hits {
			if _, ok := errSiteAllowlist[h.key]; ok {
				used[h.key] = true
			} else if s := h.v.String(); !seen[s] {
				seen[s] = true
				vs = append(vs, h.v)
			}
		}
	}
	slices.SortFunc(vs, func(a, b Violation) int { return strings.Compare(a.String(), b.String()) })
	return vs, used, nil
}

// platformErrHits decodes one go list output and checks its module
// packages, importing every dependency from its export data. It adds
// the callee and writer allowlist keys that matched to used.
func platformErrHits(out []byte, modPath string, used map[string]bool) ([]errHit, error) {
	var pkgs []typedPkg
	exports := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var p typedPkg
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		exports[p.ImportPath] = p.Export
		pkgs = append(pkgs, p)
	}
	fset := token.NewFileSet()
	gc := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		if exports[path] == "" {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(exports[path])
	})
	var hits []errHit
	n := 0
	for _, p := range pkgs {
		rel, ok := strings.CutPrefix(p.ImportPath, modPath+"/")
		if !ok && p.ImportPath != modPath {
			continue
		}
		if !ok {
			rel = "."
		}
		n++
		h, err := packageErrHits(fset, gc, p, rel, used)
		if err != nil {
			return nil, err
		}
		hits = append(hits, h...)
	}
	if n == 0 {
		// A listing without module packages would pass vacuously.
		return nil, fmt.Errorf("go list listed no package of %s", modPath)
	}
	return hits, nil
}

// importerFunc adapts a func to types.Importer.
type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// errChecker walks one type-checked package.
type errChecker struct {
	info  *types.Info
	fset  *token.FileSet
	pkg   typedPkg
	rel   string // the package directory relative to the module root
	hits  []errHit
	drops map[string]bool // "file:line" holding a // drop: <reason> comment
	used  map[string]bool // the callee and writer allowlist keys that matched
}

// packageErrHits parses and type-checks p (rel is its directory relative
// to the module root) and returns its hits.
func packageErrHits(fset *token.FileSet, gc types.Importer, p typedPkg, rel string, used map[string]bool) ([]errHit, error) {
	var files, checked []*ast.File // checked: all but the package's own generated files
	for _, name := range p.CompiledGoFiles {
		// cgo output lives in the build cache, is marked generated and maps
		// back to its source with //line: check it. Only a generated file
		// of the package directory itself is skipped.
		own := !filepath.IsAbs(name) || filepath.Dir(name) == p.Dir
		if !filepath.IsAbs(name) {
			name = filepath.Join(p.Dir, name)
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
		if !own || !ast.IsGenerated(f) {
			checked = append(checked, f)
		}
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: importerFunc(func(path string) (*types.Package, error) {
		if m, ok := p.ImportMap[path]; ok {
			path = m
		}
		return gc.Import(path)
	})}
	if _, err := conf.Check(p.ImportPath, fset, files, info); err != nil {
		return nil, fmt.Errorf("type-check %s: %w", p.ImportPath, err)
	}
	c := &errChecker{info: info, fset: fset, pkg: p, rel: rel, drops: map[string]bool{}, used: used}
	for _, f := range checked {
		for _, g := range f.Comments {
			for _, cm := range g.List {
				if dropReason.MatchString(cm.Text) {
					c.drops[c.where(cm.Slash)] = true
				}
			}
		}
		for _, d := range f.Decls {
			c.decl(d)
		}
	}
	return c.hits, nil
}

// where returns "rel/file.go:line" for a position, honouring //line
// directives (so cgo output maps back to its source), or "" when the
// position is not in the package directory (cgo's own generated files).
func (c *errChecker) where(pos token.Pos) string {
	p := c.fset.Position(pos)
	if filepath.Dir(p.Filename) != c.pkg.Dir {
		return ""
	}
	return fmt.Sprintf("%s:%d", path.Join(c.rel, filepath.Base(p.Filename)), p.Line)
}

// decl checks one top-level declaration.
func (c *errChecker) decl(d ast.Decl) {
	name := declName(d)
	ast.Inspect(d, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ExprStmt:
			if call, ok := ast.Unparen(n.X).(*ast.CallExpr); ok && c.dropsError(call) {
				c.report(n, name, call, "the error result of %s is dropped")
			}
		case *ast.DeferStmt:
			if c.dropsError(n.Call) {
				c.report(n, name, n.Call, "defer drops the error result of %s")
			}
		case *ast.GoStmt:
			if c.dropsError(n.Call) {
				c.report(n, name, n.Call, "go drops the error result of %s")
			}
		case *ast.AssignStmt:
			c.blanks(n, name, n.Lhs, n.Rhs)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(n.Names))
			for i, id := range n.Names {
				lhs[i] = id
			}
			c.blanks(n, name, lhs, n.Values)
		}
		return true
	})
}

// blanks reports a call whose error result is assigned to _, in a
// one-to-one assignment or from a multi-value call.
func (c *errChecker) blanks(n ast.Node, name string, lhs, rhs []ast.Expr) {
	if len(rhs) == 1 && len(lhs) > 1 {
		call, ok := ast.Unparen(rhs[0]).(*ast.CallExpr)
		if !ok {
			return
		}
		tuple := c.info.Types[call].Type.(*types.Tuple)
		for i, l := range lhs {
			if isBlank(l) && isError(tuple.At(i).Type()) && !c.allowed(call) {
				c.report(n, name, call, "the error result of %s is assigned to _")
				return
			}
		}
		return
	}
	for i, r := range rhs {
		if call, ok := ast.Unparen(r).(*ast.CallExpr); ok && isBlank(lhs[i]) && c.isCall(call) &&
			isError(c.info.Types[call].Type) && !c.allowed(call) {
			c.report(n, name, call, "the error result of %s is assigned to _")
		}
	}
}

// dropsError reports whether a call's results include an error and its
// callee or writer is not allowlisted.
func (c *errChecker) dropsError(call *ast.CallExpr) bool {
	if !c.isCall(call) {
		return false
	}
	switch t := c.info.Types[call].Type.(type) {
	case *types.Tuple:
		for v := range t.Variables() {
			if isError(v.Type()) {
				return !c.allowed(call)
			}
		}
		return false
	default:
		return isError(t) && !c.allowed(call)
	}
}

// isCall reports whether call calls a function: not a conversion, not a
// builtin.
func (c *errChecker) isCall(call *ast.CallExpr) bool {
	tv := c.info.Types[call.Fun]
	return !tv.IsType() && !tv.IsBuiltin()
}

// allowed reports whether call's callee is in errCalleeAllowlist (by its
// receiver's type or the method's declaring type), or it is a
// fmt.Fprint* whose writer is in errWriterAllowlist, and records the key.
func (c *errChecker) allowed(call *ast.CallExpr) bool {
	callee := c.callee(call.Fun)
	keys := []string{callee, c.declCallee(call.Fun)}
	if fprintFuncs[callee] {
		keys = append(keys, c.writer(call.Args[0]))
	}
	for i, k := range keys {
		allow := errCalleeAllowlist
		if i == 2 {
			allow = errWriterAllowlist
		}
		if _, ok := allow[k]; ok {
			c.used[k] = true
			return true
		}
	}
	return false
}

// callee names a call's function: "pkg/path.F" for a package func,
// "pkg/path.T.M" for a method (receiver type without the pointer), ""
// for a func value.
func (c *errChecker) callee(fun ast.Expr) string {
	switch f := instantiated(fun).(type) {
	case *ast.SelectorExpr:
		if sel := c.info.Selections[f]; sel != nil {
			if sel.Kind() == types.FieldVal {
				return ""
			}
			return typeName(sel.Recv()) + "." + f.Sel.Name
		}
		return funcName(c.info.Uses[f.Sel])
	case *ast.Ident:
		return funcName(c.info.Uses[f])
	}
	return ""
}

// declCallee names a method call's function by the type that declares
// the method ("net.conn.Close" for a *net.UDPConn), "" for anything else.
func (c *errChecker) declCallee(fun ast.Expr) string {
	f, ok := ast.Unparen(fun).(*ast.SelectorExpr)
	if !ok || c.info.Selections[f] == nil {
		return ""
	}
	m, ok := c.info.Selections[f].Obj().(*types.Func)
	if !ok {
		return ""
	}
	return typeName(m.Signature().Recv().Type()) + "." + m.Name()
}

// writer names a fmt.Fprint* writer argument by its type.
func (c *errChecker) writer(e ast.Expr) string { return typeName(c.info.Types[e].Type) }

// instantiated strips parentheses and type arguments from a callee:
// (f), G[int] and pkg.G[A, B] give f, G and pkg.G.
func instantiated(fun ast.Expr) ast.Expr {
	switch f := ast.Unparen(fun).(type) {
	case *ast.IndexExpr:
		return instantiated(f.X)
	case *ast.IndexListExpr:
		return instantiated(f.X)
	}
	return ast.Unparen(fun)
}

// report records a hit at n unless n's first or last line holds a
// // drop: <reason> comment or n is outside the package's own files.
func (c *errChecker) report(n ast.Node, name string, call *ast.CallExpr, format string) {
	pos := c.where(n.Pos())
	if pos == "" || c.drops[pos] || c.drops[c.where(n.End())] {
		return
	}
	what := c.callee(call.Fun)
	if what == "" {
		what = "this call"
	}
	file, _, _ := strings.Cut(pos, ":")
	c.hits = append(c.hits, errHit{file + ":" + name, Violation{pos, RuleErrDrop,
		fmt.Sprintf(format, what) + ": handle it, log it, or give the reason with a same-line // drop: <reason> comment"}})
}

// typeName is a type's qualified name without a pointer.
func typeName(t types.Type) string {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	return types.TypeString(t, nil)
}

// funcName is a package func's qualified name, "" for anything else.
func funcName(o types.Object) string {
	if f, ok := o.(*types.Func); ok {
		return f.FullName()
	}
	return ""
}

func isBlank(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "_"
}

// isError reports whether t implements error.
func isError(t types.Type) bool { return t != nil && types.Implements(t, errorType) }
