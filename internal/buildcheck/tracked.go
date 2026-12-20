package buildcheck

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// RuleTracked is a git-tracked file that is too big or a compiled binary
// (CheckTracked).
const RuleTracked = "tracked-file"

// maxTracked is the largest file the repo may track (the largest today is
// a plan of about 250 KB; a lochnessd binary is about 17 MB).
const maxTracked = 1 << 20

// binaryMagics are the first bytes of the executables the build makes.
// cafebabe is also a Java class file, which this repo has no reason to
// track either.
var binaryMagics = []struct {
	magic []byte
	kind  string
}{
	{[]byte{0x7f, 'E', 'L', 'F'}, "an ELF binary"},
	{[]byte{0xfe, 0xed, 0xfa, 0xce}, "a Mach-O binary (32-bit, big-endian)"},
	{[]byte{0xfe, 0xed, 0xfa, 0xcf}, "a Mach-O binary (64-bit, big-endian)"},
	{[]byte{0xce, 0xfa, 0xed, 0xfe}, "a Mach-O binary (32-bit)"},
	{[]byte{0xcf, 0xfa, 0xed, 0xfe}, "a Mach-O binary (64-bit)"},
	{[]byte{0xca, 0xfe, 0xba, 0xbe}, "a Mach-O universal binary (or a Java class file)"},
}

// indexEntry is a regular file in git's index: what the next commit
// stores at path.
type indexEntry struct{ path, sha string }

// lsIndex lists the regular files (modes 100644 and 100755; not symlinks
// or submodules) in root's git index, conflict stages included.
func lsIndex(root string) ([]indexEntry, error) {
	out, err := exec.Command("git", "-C", root, "ls-files", "-s", "-z").Output()
	if err != nil {
		return nil, gitError("git ls-files", err)
	}
	var es []indexEntry
	for _, rec := range strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 }) {
		meta, path, _ := strings.Cut(rec, "\t")
		if f := strings.Fields(meta); len(f) == 3 && (f[0] == "100644" || f[0] == "100755") {
			es = append(es, indexEntry{path: path, sha: f[1]})
		}
	}
	return es, nil
}

// gitError is err from the git command what, with its stderr.
func gitError(what string, err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%s: %w: %s", what, err, bytes.TrimSpace(ee.Stderr))
	}
	return fmt.Errorf("%s: %w", what, err)
}

// blobHead is a blob's size and first bytes (up to 4).
type blobHead struct {
	size int64
	head []byte
}

// readBlobs streams the blobs shas out of root's repository (git cat-file
// --batch) and keeps each one's size and first 4 bytes only, so a large
// blob costs no memory.
func readBlobs(root string, shas []string) ([]blobHead, error) {
	if len(shas) == 0 {
		return nil, nil
	}
	cmd := exec.Command("git", "-C", root, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(shas, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, _ := cmd.StdoutPipe() // drop: fails only when Stdout is set or the process started, neither here
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w", err)
	}
	heads, scanErr := scanBatch(bufio.NewReader(out), len(shas))
	io.Copy(io.Discard, out) // drop: draining so Wait returns; what is left was not asked for
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("git cat-file: %w: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return heads, scanErr
}

// scanBatch reads n objects of git cat-file --batch output from r.
func scanBatch(r *bufio.Reader, n int) ([]blobHead, error) {
	heads := make([]blobHead, 0, n)
	for range n {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, fmt.Errorf("git cat-file: reading a header: %w", err)
		}
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "blob" {
			return nil, fmt.Errorf("git cat-file: unexpected header %q", strings.TrimSpace(line))
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("git cat-file: bad size in %q", strings.TrimSpace(line))
		}
		head := make([]byte, min(size, 4))
		if _, err := io.ReadFull(r, head); err != nil {
			return nil, fmt.Errorf("git cat-file: reading %s: %w", f[0], err)
		}
		if _, err := io.CopyN(io.Discard, r, size-int64(len(head))+1); err != nil { // the rest and the newline after it
			return nil, fmt.Errorf("git cat-file: reading %s: %w", f[0], err)
		}
		heads = append(heads, blobHead{size: size, head: head})
	}
	return heads, nil
}

// CheckTracked reports every regular file in root's git index (what the
// next commit stores, whatever the work tree holds: a staged binary
// overwritten or removed in the work tree is still found) over 1 MiB or
// starting with an ELF or Mach-O magic number, so a built binary is never
// committed (twice so far, plan 3 phases 1 and 7; rows 196, 201).
func CheckTracked(root string) ([]Violation, error) {
	es, err := lsIndex(root)
	if err != nil {
		return nil, err
	}
	shas := make([]string, len(es))
	for i, e := range es {
		shas[i] = e.sha
	}
	heads, err := readBlobs(root, shas)
	if err != nil {
		return nil, err
	}
	var vs []Violation
	for i, e := range es {
		if heads[i].size > maxTracked {
			vs = append(vs, Violation{Pos: e.path, Rule: RuleTracked, Msg: fmt.Sprintf("%d bytes, over the 1 MiB limit for a tracked file", heads[i].size)})
		}
		if kind := binaryKind(heads[i].head); kind != "" {
			vs = append(vs, Violation{Pos: e.path, Rule: RuleTracked, Msg: kind + ": a build output, not a source; untrack it and add it to .gitignore"})
		}
	}
	return vs, nil
}

// binaryKind is what binaryMagics says a file starting with head is, or "".
func binaryKind(head []byte) string {
	for _, m := range binaryMagics {
		if bytes.Equal(head, m.magic) {
			return m.kind
		}
	}
	return ""
}
