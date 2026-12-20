package sshserver

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// The client's environment: only LANG and LC_*, with safe values; the
// loader and shell injection variables never pass (threats.md M14).
func TestP8_ClientEnvFilter(t *testing.T) {
	for _, c := range []struct {
		name, value string
		ok          bool
	}{
		{"LANG", "en_US.UTF-8", true}, {"LC_ALL", "C", true}, {"LC_MESSAGES", "de_DE@euro", true},
		{"LD_PRELOAD", "/tmp/x.so", false}, {"LD_LIBRARY_PATH", "/tmp", false}, {"DYLD_INSERT_LIBRARIES", "/tmp/x.dylib", false},
		{"BASH_ENV", "/tmp/x", false}, {"ENV", "/tmp/x", false}, {"IFS", "x", false}, {"PATH", "/tmp", false}, {"TERM", "xterm", false},
		{"LANG", "../../tmp/evil", false}, {"LANG", "-x", false}, {"LANG", "", false}, {"LANG", "a b", false},
		{"LANG", strings.Repeat("a", envValueMax+1), false}, {"LC_", "C", false}, {"LC_all", "C", false},
		{"LC_" + strings.Repeat("A", 33), "C", false}, {"LANGUAGE", "en", false},
	} {
		if got := clientEnvOK(c.name, c.value); got != c.ok {
			t.Errorf("%s=%q: %v", c.name, c.value, got)
		}
	}
	for term, ok := range map[string]bool{"xterm-256color": true, "screen.xterm+x": true, "": false, "x y": false, "a/b": false, strings.Repeat("x", 65): false} {
		if termOK(term) != ok {
			t.Errorf("TERM %q", term)
		}
	}
}

// The session environment is built from nothing: the account, a fixed
// PATH, the connection, TERM and the client's accepted variables.
func TestP8_SessionEnv(t *testing.T) {
	src, local := netip.MustParseAddrPort("100.64.0.2:5555"), netip.MustParseAddrPort("100.64.0.1:22")
	for goos, path := range map[string]string{"linux": "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "darwin": "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin"} {
		env := sessionEnv(alice, goos, src, local, "xterm", []string{"LANG=C"})
		want := []string{"HOME=/home/alice", "USER=alice", "LOGNAME=alice", "SHELL=/bin/sh", path,
			"SSH_CLIENT=100.64.0.2 5555 22", "SSH_CONNECTION=100.64.0.2 5555 100.64.0.1 22", "TERM=xterm", "LANG=C"}
		if !slices.Equal(env, want) {
			t.Errorf("%s: %q", goos, env)
		}
	}
	root := alice
	root.UID = 0
	if env := sessionEnv(root, "darwin", src, local, "", nil); !slices.Contains(env, "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin") {
		t.Errorf("root's PATH on macOS: %q", env)
	}
	if env := sessionEnv(alice, "linux", src, local, "", nil); slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "TERM=") }) {
		t.Errorf("TERM without a PTY: %q", env)
	}
}
