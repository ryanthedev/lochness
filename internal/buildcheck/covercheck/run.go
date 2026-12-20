package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ryanthedev/lochness/internal/buildcheck"
)

const usage = `usage: covercheck [-root DIR] PROFILE...

Merges Go coverage profiles (text format, as written by go test
-coverprofile) and fails unless every package of the module at DIR reaches
100% statement coverage and every non-test .go file with statements, under
any build tag, appears in some profile. The only exemption is a func main
whose body is the single call os.Exit(run(...)).

Exit codes: 0 all covered, 1 coverage gaps, 2 usage or input error.

Flags:
`

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("covercheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "module root `DIR`")
	fs.Usage = func() {
		say(fs.Output(), "%s", usage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 {
		say(stderr, "covercheck: no coverage profiles given\n")
		fs.Usage()
		return 2
	}
	gaps, report, err := check(*root, fs.Args())
	if err != nil {
		say(stderr, "covercheck: %v\n", err)
		return 2
	}
	if _, err := fmt.Fprint(stdout, report); err != nil {
		say(stderr, "covercheck: printing the report: %v\n", err)
		return 2
	}
	if gaps {
		return 1
	}
	return 0
}

// block is one coverage block of a profile, merged across profiles.
type block struct {
	file      string // slash path relative to the module root
	startLine int
	pos       string // "startLine.startCol,endLine.endCol"
	stmts     int
	covered   bool
}

// srcInfo is what the source tree says about a non-test file.
type srcInfo struct {
	hasStmts   bool
	exemptFrom int // line range of an exempt func main; 0 when none
	exemptTo   int
}

// check merges the profiles and compares them with the source tree. It
// returns whether any gap exists and a human-readable report.
func check(root string, profiles []string) (gaps bool, report string, err error) {
	modPath, err := buildcheck.ModulePath(root)
	if err != nil {
		return false, "", err
	}
	files, err := scanSources(root)
	if err != nil {
		return false, "", err
	}
	blocks := map[string]*block{}
	for _, p := range profiles {
		if err := readProfile(p, modPath, blocks); err != nil {
			return false, "", err
		}
	}

	type pkgStats struct {
		total, covered int
		uncovered      []*block
	}
	pkgs := map[string]*pkgStats{}
	stats := func(file string) *pkgStats {
		dir := path.Dir(file)
		if pkgs[dir] == nil {
			pkgs[dir] = &pkgStats{}
		}
		return pkgs[dir]
	}
	seen := map[string]bool{}
	for _, b := range blocks {
		info, ok := files[b.file]
		if !ok {
			continue // a file the tree no longer has, or a test-only file
		}
		seen[b.file] = true
		if b.startLine >= info.exemptFrom && b.startLine <= info.exemptTo {
			continue
		}
		s := stats(b.file)
		s.total += b.stmts
		if b.covered {
			s.covered += b.stmts
		} else if b.stmts > 0 {
			s.uncovered = append(s.uncovered, b)
		}
	}
	var missing []string
	for file, info := range files {
		if info.hasStmts && !seen[file] {
			missing = append(missing, file)
			stats(file) // the package shows up as failing
		}
	}
	slices.Sort(missing)

	var sb strings.Builder
	for _, dir := range slices.Sorted(maps.Keys(pkgs)) {
		s := pkgs[dir]
		var pkgMissing []string
		for _, m := range missing {
			if path.Dir(m) == dir {
				pkgMissing = append(pkgMissing, m)
			}
		}
		pct := 100.0
		if s.total > 0 {
			pct = 100 * float64(s.covered) / float64(s.total)
		}
		if s.covered == s.total && pkgMissing == nil {
			fmt.Fprintf(&sb, "ok    %s %.1f%%\n", dir, pct)
			continue
		}
		gaps = true
		fmt.Fprintf(&sb, "FAIL  %s %.1f%% (%d of %d statements)\n", dir, pct, s.covered, s.total)
		slices.SortFunc(s.uncovered, func(a, b *block) int {
			return cmp.Or(strings.Compare(a.file, b.file), cmp.Compare(a.startLine, b.startLine), strings.Compare(a.pos, b.pos))
		})
		for _, u := range s.uncovered {
			fmt.Fprintf(&sb, "      uncovered %s:%s\n", u.file, u.pos)
		}
		for _, m := range pkgMissing {
			fmt.Fprintf(&sb, "      missing   %s (has statements, absent from every profile)\n", m)
		}
	}
	if gaps {
		sb.WriteString("covercheck: FAIL: coverage below 100%\n")
	} else {
		fmt.Fprintf(&sb, "covercheck: ok: %d packages at 100%%\n", len(pkgs))
	}
	return gaps, sb.String(), nil
}

// scanSources parses every non-test .go file buildcheck.GoFiles lists (all
// build tags, same skip list as the import checks).
func scanSources(root string) (map[string]srcInfo, error) {
	rels, err := buildcheck.GoFiles(root)
	if err != nil {
		return nil, err
	}
	files := map[string]srcInfo{}
	fset := token.NewFileSet()
	for _, rel := range rels {
		if strings.HasSuffix(rel, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		var info srcInfo
		ast.Inspect(f, func(n ast.Node) bool {
			var body *ast.BlockStmt
			switch n := n.(type) {
			case *ast.FuncDecl:
				if f.Name.Name == "main" && isExemptMain(n) {
					info.exemptFrom = fset.Position(n.Pos()).Line
					info.exemptTo = fset.Position(n.End()).Line
					return false
				}
				body = n.Body
			case *ast.FuncLit:
				body = n.Body
			}
			if body != nil && len(body.List) > 0 {
				info.hasStmts = true
			}
			return true
		})
		files[rel] = info
	}
	return files, nil
}

// isExemptMain reports whether fn is `func main() { os.Exit(run(...)) }`.
func isExemptMain(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Name.Name != "main" || fn.Body == nil || len(fn.Body.List) != 1 {
		return false
	}
	stmt, ok := fn.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	exit, ok := stmt.X.(*ast.CallExpr)
	if !ok || len(exit.Args) != 1 {
		return false
	}
	sel, ok := exit.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Exit" {
		return false
	}
	if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "os" {
		return false
	}
	inner, ok := exit.Args[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	fun, ok := inner.Fun.(*ast.Ident)
	return ok && fun.Name == "run"
}

// readProfile merges one text coverage profile into blocks. Lines look like
// "<import path>/<file>.go:L.C,L.C <stmts> <count>" after a "mode:" line.
// Blocks of files outside the module are ignored.
func readProfile(name, modPath string, blocks map[string]*block) error {
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		b, err := parseBlock(line)
		if err != nil {
			return fmt.Errorf("%s:%d: %w", name, n, err)
		}
		rel, ok := strings.CutPrefix(b.file, modPath+"/")
		if !ok {
			continue
		}
		b.file = rel
		key := rel + ":" + b.pos
		if prev, ok := blocks[key]; ok {
			prev.covered = prev.covered || b.covered
			continue
		}
		blocks[key] = &b
	}
	return nil
}

func parseBlock(line string) (block, error) {
	colon := strings.LastIndexByte(line, ':')
	if colon < 0 {
		return block{}, errors.New("malformed profile line: no file name")
	}
	fields := strings.Fields(line[colon+1:])
	if len(fields) != 3 {
		return block{}, errors.New("malformed profile line: want <range> <stmts> <count>")
	}
	start, _, _ := strings.Cut(fields[0], ".")
	startLine, err1 := strconv.Atoi(start)
	stmts, err2 := strconv.Atoi(fields[1])
	count, err3 := strconv.Atoi(fields[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return block{}, fmt.Errorf("malformed profile line: %w", err)
	}
	return block{file: line[:colon], startLine: startLine, pos: fields[0], stmts: stmts, covered: count > 0}, nil
}

// say prints one of covercheck's own messages. A failed write to the terminal
// has nowhere left to be reported and the exit code still says how the
// run ended, so its error is dropped here, the one place. (buildcheck
// may not import internal/platform/cliflag, whose Say this mirrors.)
func say(w io.Writer, format string, a ...any) {
	_, _ = fmt.Fprintf(w, format, a...) // drop: a message has nowhere left to report a failed write (see say)
}
