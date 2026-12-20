package buildcheck

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The real tree's index holds no file over 1 MiB and no ELF or Mach-O
// binary.
// (git ls-files is invisible to the test cache: only an uncached run,
// make gate's -count=1, is authoritative.)
func TestTrackedRealTree(t *testing.T) {
	vs, err := CheckTracked(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

// gitRepo is a fresh git repository in a temp dir with files written and
// staged (git add; no commit is needed: the index is what is checked).
func gitRepo(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	git(t, root, "init", "-q")
	for rel, data := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if len(files) > 0 {
		git(t, root, "add", "-A")
	}
	return root
}

func git(t *testing.T, root string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

func trackedLines(t *testing.T, root string) []string {
	t.Helper()
	vs, err := CheckTracked(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range vs {
		if v.Rule != RuleTracked {
			t.Errorf("rule %q", v.Rule)
		}
		got = append(got, v.Pos+": "+v.Msg)
	}
	slices.Sort(got)
	return got
}

const binaryMsg = ": a build output, not a source; untrack it and add it to .gitignore"

// Every staged regular file is checked from its index blob (no binary or
// large fixture is committed, or the real-tree check would flag it).
func TestTrackedFixture(t *testing.T) {
	root := gitRepo(t, map[string][]byte{
		"big.md":          bytes.Repeat([]byte("a"), maxTracked+1),
		"limit.md":        bytes.Repeat([]byte("a"), maxTracked),
		"bin/elf":         {0x7f, 'E', 'L', 'F', 2, 1, 1},
		"bin/macho64":     {0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1},
		"bin/macho32":     {0xce, 0xfa, 0xed, 0xfe},
		"bin/macho64be":   {0xfe, 0xed, 0xfa, 0xcf},
		"bin/macho32be":   {0xfe, 0xed, 0xfa, 0xce},
		"bin/fat":         {0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2},
		"short":           {0x7f, 'E'},
		"empty":           {},
		"src/main.go":     []byte("package main\n"),
		"big-elf/lochnes": append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte{0}, maxTracked)...),
	})
	if err := os.Symlink("bin/elf", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	git(t, root, "add", "link") // a symlink's blob is its target: skipped
	want := []string{
		"big-elf/lochnes: 1048580 bytes, over the 1 MiB limit for a tracked file",
		"big-elf/lochnes: an ELF binary" + binaryMsg,
		"big.md: 1048577 bytes, over the 1 MiB limit for a tracked file",
		"bin/elf: an ELF binary" + binaryMsg,
		"bin/fat: a Mach-O universal binary (or a Java class file)" + binaryMsg,
		"bin/macho32: a Mach-O binary (32-bit)" + binaryMsg,
		"bin/macho32be: a Mach-O binary (32-bit, big-endian)" + binaryMsg,
		"bin/macho64: a Mach-O binary (64-bit)" + binaryMsg,
		"bin/macho64be: a Mach-O binary (64-bit, big-endian)" + binaryMsg,
	}
	if got := trackedLines(t, root); !slices.Equal(got, want) {
		t.Fatalf("violations\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Plan 3 row 201: what git will commit is checked, not the work tree: a
// staged binary removed from the work tree (rm, not git rm) or
// overwritten there with text is still found, and a text file staged
// then replaced by a binary in the work tree is not (it is not staged).
func TestTrackedChecksTheIndex(t *testing.T) {
	elf := []byte{0x7f, 'E', 'L', 'F', 2}
	root := gitRepo(t, map[string][]byte{"gone": elf, "overwritten": elf, "text": []byte("hi\n")})
	for _, step := range []error{
		os.Remove(filepath.Join(root, "gone")),
		os.WriteFile(filepath.Join(root, "overwritten"), []byte("just text\n"), 0o644),
		os.WriteFile(filepath.Join(root, "text"), elf, 0o644),
	} {
		if step != nil {
			t.Fatal(step)
		}
	}
	want := []string{"gone: an ELF binary" + binaryMsg, "overwritten: an ELF binary" + binaryMsg}
	if got := trackedLines(t, root); !slices.Equal(got, want) {
		t.Fatalf("violations %q, want %q", got, want)
	}
	if got := trackedLines(t, gitRepo(t, nil)); len(got) != 0 {
		t.Fatalf("an empty index: %q", got)
	}
}

func TestTrackedErrors(t *testing.T) {
	t.Run("not a repo", func(t *testing.T) {
		if _, err := CheckTracked(t.TempDir()); err == nil || !strings.HasPrefix(err.Error(), "git ls-files: exit status") || !strings.Contains(err.Error(), "not a git repository") {
			t.Fatalf("CheckTracked = %v", err)
		}
	})
	t.Run("no git", func(t *testing.T) {
		t.Setenv("PATH", "")
		if _, err := CheckTracked(t.TempDir()); err == nil || !strings.HasPrefix(err.Error(), "git ls-files: exec: ") {
			t.Fatalf("CheckTracked = %v", err)
		}
		if _, err := readBlobs(t.TempDir(), []string{"x"}); err == nil || !strings.HasPrefix(err.Error(), "git cat-file: exec: ") {
			t.Fatalf("readBlobs = %v", err)
		}
	})
	t.Run("cat-file fails", func(t *testing.T) {
		if _, err := readBlobs(t.TempDir(), []string{"abc"}); err == nil || !strings.HasPrefix(err.Error(), "git cat-file: exit status") || !strings.Contains(err.Error(), "not a git repository") {
			t.Fatalf("readBlobs = %v", err)
		}
	})
	t.Run("object gone from the store", func(t *testing.T) {
		root := gitRepo(t, map[string][]byte{"f": []byte("x\n")})
		const sha = "587be6b4c3f93f93c489c0111bba5596147a26cb" // git hash-object of "x\n"
		if err := os.Remove(filepath.Join(root, ".git", "objects", sha[:2], sha[2:])); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckTracked(root); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("CheckTracked = %v", err)
		}
	})
	t.Run("missing object", func(t *testing.T) {
		root := gitRepo(t, nil)
		sha := strings.Repeat("0", 40)
		if _, err := readBlobs(root, []string{sha}); err == nil || err.Error() != "git cat-file: unexpected header \""+sha+" missing\"" {
			t.Fatalf("readBlobs = %v", err)
		}
	})
}

// scanBatch refuses output that is not n well-formed blobs.
func TestScanBatch(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "git cat-file: reading a header: EOF",
		"s blob x\n":             `git cat-file: bad size in "s blob x"`,
		"s blob -1\n":            `git cat-file: bad size in "s blob -1"`,
		"s tree 3\nabc\n":        `git cat-file: unexpected header "s tree 3"`,
		"s blob 9\nab":           "git cat-file: reading s: unexpected EOF",
		"s blob 9\nabcdef":       "git cat-file: reading s: EOF",
		"s blob 2\nab\nt blob 1": "git cat-file: reading a header: EOF",
	} {
		if _, err := scanBatch(bufio.NewReader(strings.NewReader(in)), 2); err == nil || err.Error() != want {
			t.Errorf("scanBatch(%q) = %v, want %q", in, err, want)
		}
	}
	heads, err := scanBatch(bufio.NewReader(strings.NewReader("s blob 6\n\x7fELF..\nt blob 0\n\n")), 2)
	if err != nil || len(heads) != 2 || heads[0].size != 6 || string(heads[0].head) != "\x7fELF" || heads[1].size != 0 || len(heads[1].head) != 0 {
		t.Fatalf("scanBatch = %+v, %v", heads, err)
	}
}

// .gitignore ignores every program under cmd/ where a bare go build puts
// it: at the repo root and beside its sources.
func TestGitignoreCoversEveryCmd(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	cmds, err := os.ReadDir(filepath.Join(repoRoot, "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if !c.IsDir() {
			continue
		}
		for _, want := range []string{"/" + c.Name(), "/cmd/" + c.Name() + "/" + c.Name()} {
			if !slices.Contains(lines, want) {
				t.Errorf(".gitignore lacks %s", want)
			}
		}
	}
}
