package sshserver

import (
	"os"
	"testing"
)

// The test binary doubles as the session helper (as lochnessd does):
// testHelperArg runs it with the real OS except that it may run as this
// user (no setgroups, the root check passed), so the runner's tests need
// no root; rootHelperArg is the real helper (root only: the lab).
const (
	testHelperArg = "ssh-session-helper-test"
	rootHelperArg = "ssh-session-helper-root"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case testHelperArg:
			o := realOS()
			first := true // the root check passes; the drop's check sees the real euid
			o.geteuid = func() int {
				if first {
					first = false
					return 0
				}
				return os.Geteuid()
			}
			o.setgroups = func([]int) error { return nil }
			o.exists = func(string) bool { return false } // no login -f: it needs root
			os.Exit(helper(o, os.Stderr))
		case rootHelperArg:
			os.Exit(Helper(os.Stderr))
		}
	}
	os.Exit(m.Run())
}
