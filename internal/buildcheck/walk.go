package buildcheck

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Violation is one broken rule, located at a file position or a module.
type Violation struct {
	Pos  string // "dir/file.go:line" relative to the root, or "module@version"
	Rule string // one of the Rule* constants
	Msg  string
}

// Rule names carried by Violation.Rule.
const (
	RuleUnmatched = "unmatched-path" // package path matches no row of the import table
	RuleImport    = "import"         // forbidden stdlib or module-internal import
	RuleCgo       = "cgo"            // import "C" outside cmd/lochness-ios
	RuleMacOnly   = "mac-only"       // darwin file selected for GOOS=ios importing os/exec or x/net/route
	RuleIOSGraph  = "ios-graph"      // forbidden package or import in the iOS link graph
	RuleTestOnly  = "test-only"      // test-support package imported from a non-test file
	RuleWallClock = "wall-clock"     // wall-clock call or dot-import of time/context in a core
	RuleAllowlist = "allowlist"      // third-party import not allowlisted for the importer
	RuleLicense   = "license"        // dependency license not on the allowed list
	RuleDrop      = "drop"           // blank-assigned call result without a same-line reason comment
	RuleSecretLog = "secret-log"     // secret-named identifier in a logging or formatting call
	RuleErrDrop   = "err-drop"       // error result of a call dropped (typed check)
)

func (v Violation) String() string { return v.Pos + ": [" + v.Rule + "] " + v.Msg }

// ModulePath returns the module path declared in root/go.mod.
func ModulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("buildcheck: %w", err)
	}
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "module" {
			if p, err := strconv.Unquote(fields[1]); err == nil {
				return p, nil
			}
			return fields[1], nil
		}
	}
	return "", fmt.Errorf("buildcheck: no module directive in %s", filepath.Join(root, "go.mod"))
}

// GoFiles lists every .go file of the module rooted at root, as slash paths
// relative to root, whatever its build tags. Like the go tool it skips
// testdata trees and files and directories whose names start with "." or
// "_"; it also skips directories holding their own go.mod (nested modules
// are separate builds). Both the import checks and covercheck use this list.
func GoFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p == root {
				return nil
			}
			if name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			_, err := os.Lstat(filepath.Join(p, "go.mod"))
			switch {
			case err == nil:
				return filepath.SkipDir
			case !errors.Is(err, fs.ErrNotExist):
				return fmt.Errorf("checking %s for go.mod: %w", p, err)
			}
			return nil
		}
		if strings.HasSuffix(name, ".go") && !strings.HasPrefix(name, ".") && !strings.HasPrefix(name, "_") {
			rel, _ := filepath.Rel(root, p) // drop: p is always under root
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("buildcheck: %w", err)
	}
	return files, nil
}
