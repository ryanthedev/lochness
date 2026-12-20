package main

import (
	"os"
	"os/exec"
	"slices"
	"testing"
)

// childEnv makes the test binary run lochness-server itself (TestMain),
// so a test can run a subcommand as a separate OS process, with its own
// SQLite handle, as an admin would.
const childEnv = "LOCHNESS_SERVER_TEST_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		args := os.Args[1:]
		if i := slices.Index(args, "--"); i >= 0 {
			args = args[i+1:]
		}
		os.Exit(run(args, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// runProcess runs lochness-server with args in a child process and
// returns its combined output; a non-zero exit fails the test.
func runProcess(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"--"}, args...)...)
	cmd.Env = append(os.Environ(), childEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("lochness-server %v (process %d): %v\n%s", args, cmd.ProcessState.Pid(), err, out)
	}
	return string(out)
}
