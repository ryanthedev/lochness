package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ryanthedev/lochness/internal/cli"
	"github.com/ryanthedev/lochness/internal/kernel/logtest"
	"github.com/ryanthedev/lochness/internal/node/adapters/ipc"
)

// logT is a testing.TB that also records every Logf line.
type logT struct {
	testing.TB
	mu    sync.Mutex
	lines []string
}

func (l *logT) Logf(format string, args ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
	l.mu.Unlock()
	l.TB.Logf(format, args...)
}

func (l *logT) Lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}

// userinfoLeak returns the first of parts that text holds n adjacent
// characters of (ignoring case), or "".
func userinfoLeak(text string, n int, parts ...string) string {
	text = strings.ToLower(text)
	for _, p := range parts {
		for i := 0; i+n <= len(p); i++ {
			if strings.Contains(text, p[i:i+n]) {
				return p
			}
		}
	}
	return ""
}

// The fix, end to end: `lochness up --server URL`, with the server key
// pinned and without (first use), through the local API to a registered
// node's backend and the real control adapter, refuses a server URL with
// user info without showing any part of it on the CLI's output, in the
// daemon's log lines or in the node's status, whether or not the URL
// parses.
func TestUpServerURLUserinfoNeverShown(t *testing.T) {
	lt := &logT{TB: t}
	c := Start(lt, Options{})
	n := c.AddNode()

	dir, err := os.MkdirTemp("", "ln") // short: a unix socket path is limited
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	check(t, err)
	var apiLogs logtest.Recorder
	srv := &http.Server{Handler: ipc.Handler(n.Backend(), ipc.Options{Logf: apiLogs.Logf})}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("local API Serve: %v", err)
		}
	})

	host := strings.TrimPrefix(c.URL, "http://")
	parts := []string{"zqxu", "qjvk", "wkxq"} // user name, password pieces
	for _, raw := range []string{
		"http://zqxu:qjvk/wkxq@" + host,  // '/'
		"http://zqxu:qjvk?wkxq@host",     // '?'
		"http://zqxu:qjvk#wkxq@host",     // '#'
		"http://zqxu:qjvk@wkxq@host",     // '@'
		"http://zqxu:qjvk%wkxq@host",     // '%': a bad escape
		"http://zqxu:12/qjvk@host",       // parses as port 12
		"zqxu:qjvk@host",                 // no scheme
		"http://zqxu:qjvk/wkxq@host:bad", // fails after the '@' too
		"http://zqxu:qjvk@" + host,       // well-formed, the real server
	} {
		for _, pin := range []bool{false, true} {
			args := []string{"--socket", sock, "up", "--server", raw, "--authkey", "-", "--hostname", "h"}
			if pin {
				args = append(args, "--server-key", c.Key.String())
			}
			var stdout, stderr bytes.Buffer
			code := cli.Run(args, &stdout, &stderr, cli.Deps{Stdin: strings.NewReader(c.AuthKey)})
			if code != 1 || !strings.Contains(stderr.String(), "control: server URL") {
				t.Errorf("up --server %q (pinned %v) = exit %d, stderr %q; want the URL refused", raw, pin, code, stderr.String())
			}
			out := stdout.String() + stderr.String() + fmt.Sprintf("%+v", n.Backend().Status())
			if p := userinfoLeak(out, 2, parts...); p != "" {
				t.Errorf("up --server %q (pinned %v) shows %q: %s", raw, pin, p, out)
			}
		}
	}
	// The local API's lines are checked for any two adjacent characters;
	// the whole cluster's for three, as two can occur in unrelated lines
	// (Linux's batchconn line says "rxq-ovfl").
	apiLines := apiLogs.Lines()
	if !slices.ContainsFunc(apiLines, func(l string) bool { return strings.HasPrefix(l, "local API: up failed: control: server URL") }) {
		t.Errorf("no local API refusal logged: %q", apiLines)
	}
	for _, l := range apiLines {
		if p := userinfoLeak(l, 2, parts...); p != "" {
			t.Errorf("local API log line %q shows %q", l, p)
		}
	}
	for _, l := range lt.Lines() {
		if p := userinfoLeak(l, 3, parts...); p != "" {
			t.Errorf("log line %q shows %q", l, p)
		}
	}
}
