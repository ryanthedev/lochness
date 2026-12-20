package buildcheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// The source rules of docs/errors-and-logging.md. Both are syntactic (the
// AST of one file plus the type names of its package; no go/types), and
// both cover only non-test, non-generated files under internal/ and cmd/.

// secretLogAllowlist holds the RuleSecretLog false positives, keyed
// "file:func" (a method is "Recv.Method"), each with the reason it is not
// a leak. A test checks that every entry still matches a real hit.
var secretLogAllowlist = map[string]string{
	"internal/node/adapters/wgdevice/wgdevice.go:renderFull": "builds the UAPI config handed to wireguard-go, never a log line or an error",
}

// logFuncs are the callee names whose arguments RuleSecretLog inspects,
// whatever their receiver or package.
var logFuncs = set("Logf logf Printf Println Print Errorf Fatalf Sprintf Fprintf Fprintln Say say")

// secretNames are the exact identifiers RuleSecretLog denies, besides the
// priv*/ *Priv shapes (isSecretName).
var secretNames = set("AuthKey authKey NodePrivate DiscoPrivate MachinePrivate meshKey")

// predeclaredTypes are the universe-scope type names: a call of one is a
// conversion. A local func shadowing one is misread as a conversion.
var predeclaredTypes = set(`any bool byte complex64 complex128 error float32 float64
	int int8 int16 int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr`)

// CheckSource applies the source rules to the module rooted at root:
// RuleDrop (a blank assignment of a call needs a same-line comment giving
// the reason) and RuleSecretLog (no secret-named identifier in the
// arguments of a logging or formatting call, outside secretLogAllowlist).
func CheckSource(root string) ([]Violation, error) {
	_, files, err := load(root)
	if err != nil {
		return nil, err
	}
	var linted []srcFile
	types := map[string]map[string]bool{} // package dir -> type names declared in its non-test files
	for _, f := range files {
		if f.test {
			continue
		}
		if !ast.IsGenerated(f.ast) && (under(f.rel, "internal") || under(f.rel, "cmd")) {
			linted = append(linted, f)
		}
		if types[f.dir] == nil {
			types[f.dir] = map[string]bool{}
		}
		ast.Inspect(f.ast, func(n ast.Node) bool {
			if ts, ok := n.(*ast.TypeSpec); ok {
				types[f.dir][ts.Name.Name] = true
			}
			return true
		})
	}
	var vs []Violation
	for _, f := range linted {
		vs = append(vs, drops(f, types[f.dir])...)
		for _, h := range secretLogs(f) {
			if secretLogAllowlist[h.key] == "" {
				vs = append(vs, h.v)
			}
		}
	}
	return vs, nil
}

// drops finds blank assignments (`_ =`, `_, _ =`) with a call on the right
// and no comment on the statement's first or last line. types are the
// package's own type names, so `_ = T(x)` reads as a conversion.
func drops(f srcFile, types map[string]bool) []Violation {
	commented := map[int]bool{} // lines holding a non-empty comment
	for _, g := range f.ast.Comments {
		for _, c := range g.List {
			text := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(c.Text, "//"), "/*"), "*/")
			if strings.TrimSpace(text) != "" {
				commented[f.fset.Position(c.Slash).Line] = true
			}
		}
	}
	var vs []Violation
	ast.Inspect(f.ast, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN || !allBlank(as.Lhs) || !hasCall(as.Rhs, types) {
			return true
		}
		if !commented[f.fset.Position(as.Pos()).Line] && !commented[f.fset.Position(as.End()).Line] {
			vs = append(vs, Violation{f.pos(as.Pos()), RuleDrop,
				"a dropped call result needs a same-line comment giving the reason (// drop: <reason>)"})
		}
		return true
	})
	return vs
}

func allBlank(es []ast.Expr) bool {
	for _, e := range es {
		if id, ok := e.(*ast.Ident); !ok || id.Name != "_" {
			return false
		}
	}
	return true
}

// hasCall reports whether any expression is a call that is not a
// conversion.
func hasCall(es []ast.Expr, types map[string]bool) bool {
	for _, e := range es {
		if c, ok := e.(*ast.CallExpr); ok && !isType(c.Fun, types) {
			return true
		}
	}
	return false
}

// isType reports whether a callee is syntactically a type: a type
// literal, a pointer, a predeclared or package-local type name, any of
// them parenthesised or instantiated. pkg.T cannot be told from pkg.F.
func isType(e ast.Expr, types map[string]bool) bool {
	switch e := e.(type) {
	case *ast.ParenExpr:
		return isType(e.X, types)
	case *ast.IndexExpr:
		return isType(e.X, types)
	case *ast.IndexListExpr:
		return isType(e.X, types)
	case *ast.Ident:
		return predeclaredTypes[e.Name] || types[e.Name]
	case *ast.StarExpr, *ast.ArrayType, *ast.MapType, *ast.ChanType, *ast.FuncType, *ast.InterfaceType, *ast.StructType:
		return true
	}
	return false
}

// secretHit is one RuleSecretLog finding and its allowlist key.
type secretHit struct {
	key string // "file:func"
	v   Violation
}

// secretLogs finds logging and formatting calls whose arguments mention a
// secret name. String literals are never inspected.
func secretLogs(f srcFile) []secretHit {
	var hits []secretHit
	for _, d := range f.ast.Decls {
		key := f.rel + ":" + declName(d)
		ast.Inspect(d, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || !logFuncs[calleeName(c.Fun)] {
				return true
			}
			for _, a := range c.Args {
				ast.Inspect(a, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok && isSecretName(id.Name) {
						hits = append(hits, secretHit{key, Violation{f.pos(id.Pos()), RuleSecretLog, fmt.Sprintf(
							"%s may hold a secret; never log or format it (see docs/errors-and-logging.md)", id.Name)}})
					}
					return true
				})
			}
			return true
		})
	}
	return hits
}

// isSecretName is the deny list: the exact secretNames, and names that
// start with "priv" or end with "Priv" (so IsPrivate does not match).
func isSecretName(name string) bool {
	return secretNames[name] || strings.HasPrefix(name, "priv") || strings.HasSuffix(name, "Priv")
}

// calleeName is the last identifier of a callee: f, pkg.F or x.y.M.
func calleeName(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

// declName names a top-level declaration for the allowlist: "F" for a
// func, "Recv.M" for a method (Recv is the receiver's first identifier,
// so *T, T[K] and (T) all give T), "" for anything else.
func declName(d ast.Decl) string {
	fd, ok := d.(*ast.FuncDecl)
	if !ok {
		return ""
	}
	if fd.Recv == nil {
		return fd.Name.Name
	}
	var recv string
	ast.Inspect(fd.Recv.List[0].Type, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && recv == "" {
			recv = id.Name
		}
		return recv == ""
	})
	return recv + "." + fd.Name.Name
}
