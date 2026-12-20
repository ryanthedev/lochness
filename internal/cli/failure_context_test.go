package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("stdout closed") }

// DW-11.4 (accepted side effect): lochness status exits 1 when its table
// cannot be written to stdout.
func TestP5_DW_11_4_StatusStdoutFails(t *testing.T) {
	f := &fakeClient{status: running}
	var errOut bytes.Buffer
	code := Run([]string{"status"}, failingWriter{}, &errOut, Deps{Connect: func(string) Client { return f }})
	if want := "lochness status: printing the status: stdout closed\n"; code != 1 || errOut.String() != want {
		t.Fatalf("Run = %d, stderr %q; want 1, %q", code, errOut.String(), want)
	}
}

// --server-key's usage error says what is wrong with the key.
func TestServerKeyErrorSaysWhy(t *testing.T) {
	code, _, errOut := run(&fakeClient{}, "up", "--server", "http://s", "--server-key", "mkey:abc")
	if want := `--server-key "mkey:abc": want mkey: and 64 hex digits (keys: mkey: key has 3 hex digits, want 64)`; code != 2 || !strings.Contains(errOut, want) {
		t.Fatalf("Run = %d, stderr %q; want 2 and %q", code, errOut, want)
	}
}

// rawSocket answers the first request on a fresh unix socket with answer,
// then closes the connection.
func rawSocket(t *testing.T, answer string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lncli") // short: sun_path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		c.Read(buf)
		c.Write([]byte(answer))
	}()
	return sock
}

// DW-11.5: a non-200 answer shows its status and at most 256 bytes of its
// body, quoted, however long the body is.
func TestP5_DW_11_5_ErrorBodyCapped(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	sock := rawSocket(t, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 1048576\r\n\r\n"+big)
	_, err := NewClient(sock).Status(context.Background())
	want := `lochnessd answered "500 Internal Server Error": "` + strings.Repeat("x", 256) + `"`
	if err == nil || err.Error() != want {
		t.Fatalf("Status = %.400v, want %.400s", err, want)
	}
}

// DW-11.5: a control byte in the body is quoted, not printed raw.
func TestP5_DW_11_5_ErrorBodyQuoted(t *testing.T) {
	sock := rawSocket(t, "HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nno\x1b[31m way\n")
	_, err := NewClient(sock).Status(context.Background())
	if want := `lochnessd answered "403 Forbidden": "no\x1b[31m way"`; err == nil || err.Error() != want {
		t.Fatalf("Status = %v, want %s", err, want)
	}
}

// DW-11.5: a 200 whose body breaks off keeps the status in the error.
func TestP5_DW_11_5_BodyReadFailureKeepsStatus(t *testing.T) {
	sock := rawSocket(t, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"backend")
	_, err := NewClient(sock).Status(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "reading the answer of lochnessd (200 OK): ") {
		t.Fatalf("Status = %v", err)
	}
}

// A status value holding a newline makes tabwriter flush the rows above
// it early. A write that fails there, once, still exits 1: before
// cliflag.WriteTable the error was dropped and the next Flush could
// return nil or panic.
func TestStatusStdoutFailsOnEarlyFlush(t *testing.T) {
	st := running
	st.Warning = "first line\nsecond line"
	f := &fakeClient{status: st}
	var errOut bytes.Buffer
	code := Run([]string{"status"}, &failOnce{}, &errOut, Deps{Connect: func(string) Client { return f }})
	if want := "lochness status: printing the status: stdout closed\n"; code != 1 || errOut.String() != want {
		t.Fatalf("Run = %d, stderr %q; want 1, %q", code, errOut.String(), want)
	}
}

// failOnce fails its first write only.
type failOnce struct{ failed bool }

func (w *failOnce) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return 0, errors.New("stdout closed")
	}
	return len(p), nil
}
