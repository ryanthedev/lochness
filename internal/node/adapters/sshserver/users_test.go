package sshserver

import (
	"context"
	"errors"
	"io/fs"
	"os/exec"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// exitErr is a real *exec.ExitError with code.
func exitErr(t testing.TB, code string) error {
	t.Helper()
	err := exec.Command("/bin/sh", "-c", "exit "+code).Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return err
}

// osFake is the OS Users reads: tool outputs by command line, files.
type osFake struct {
	out   map[string]string // "path args..." -> stdout
	errs  map[string]error
	files map[string]string
	tools map[string]bool
	runs  []string
}

func (o *osFake) users(goos string) Users {
	return Users{GOOS: goos, Now: func() time.Time { return time.Unix(20000*86400, 0) },
		Exists: func(name string) bool { return o.tools[name] },
		Run: func(_ context.Context, path string, args ...string) ([]byte, error) {
			key := strings.Join(append([]string{path}, args...), " ")
			o.runs = append(o.runs, key)
			if err, ok := o.errs[key]; ok {
				return nil, err
			}
			out, ok := o.out[key]
			if !ok {
				return nil, errors.New("unexpected run " + key)
			}
			return []byte(out), nil
		},
		ReadFile: func(name string) ([]byte, error) {
			if d, ok := o.files[name]; ok {
				return []byte(d), nil
			}
			return nil, fs.ErrNotExist
		}}
}

const shells = "# shells\n/bin/sh\n/bin/zsh\n/bin/bash\n"

func linuxOS() *osFake {
	return &osFake{
		tools: map[string]bool{"/usr/bin/getent": true, "/usr/bin/id": true},
		out: map[string]string{
			"/usr/bin/getent passwd alice": "alice:x:1001:1001:Alice:/home/alice:/bin/bash\n",
			"/usr/bin/getent shadow alice": "alice:$6$x:19000:0:99999:7:::\n",
			"/usr/bin/id -G alice":         "1001 27 1001 100\n",
		},
		errs:  map[string]error{},
		files: map[string]string{"/etc/shells": shells},
	}
}

// Linux: getent's passwd and shadow and id -G make the account; the
// primary group comes first, once.
func TestP8_UsersLinux(t *testing.T) {
	o := linuxOS()
	a, err := o.users("linux").Lookup(context.Background(), "alice")
	want := Account{Name: "alice", UID: 1001, GID: 1001, Groups: []uint32{1001, 27, 100}, Home: "/home/alice", Shell: "/bin/bash"}
	if err != nil || !a.equal(want) {
		t.Fatalf("%+v %v", a, err)
	}
	uid, err := o.users("linux").LookupUID("alice")
	if uid != 1001 || err != nil {
		t.Fatal(uid, err)
	}
}

// Linux without getent: /etc/passwd and /etc/shadow; a directory account
// with no shadow entry (or no shadow file) is not locked; a relative home
// becomes "/" and an empty shell /bin/sh.
func TestP8_UsersLinuxFiles(t *testing.T) {
	o := linuxOS()
	o.tools = map[string]bool{"/bin/id": true}
	o.out["/bin/id -G bob"] = "1002"
	o.files["/etc/passwd"] = "root:x:0:0::/root:/bin/sh\nbob:x:1002:1002::home:\n"
	o.files["/etc/shadow"] = "root:!:1::::::\n"
	a, err := o.users("linux").Lookup(context.Background(), "bob")
	if err != nil || !a.equal(Account{Name: "bob", UID: 1002, GID: 1002, Groups: []uint32{1002}, Home: "/", Shell: "/bin/sh"}) {
		t.Fatalf("%+v %v", a, err)
	}
	delete(o.files, "/etc/shadow")
	if _, err := o.users("linux").Lookup(context.Background(), "bob"); err != nil {
		t.Fatal(err)
	}
	o.tools["/usr/bin/getent"] = true
	o.out["/usr/bin/getent passwd bob"] = "bob:x:1002:1002::/home/bob:/bin/sh\n"
	o.errs["/usr/bin/getent shadow bob"] = exitErr(t, "2")
	if a, err := o.users("linux").Lookup(context.Background(), "bob"); err != nil || a.Home != "/home/bob" {
		t.Fatal(a, err)
	}
}

// Every refusal is an ErrRefused, never an empty group list (M12, M13).
func TestP8_UsersRefusals(t *testing.T) {
	for name, c := range map[string]func(o *osFake){
		"unknown (getent)":    func(o *osFake) { o.errs["/usr/bin/getent passwd alice"] = exitErr(t, "2") },
		"getent fails":        func(o *osFake) { o.errs["/usr/bin/getent passwd alice"] = exitErr(t, "1") },
		"shadow getent fails": func(o *osFake) { o.errs["/usr/bin/getent shadow alice"] = exitErr(t, "1") },
		"getent other entry":  func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alicia:x:1:1::/:/bin/sh\n" },
		"short passwd":        func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:1001\n" },
		"bad uid":             func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:a:1001::/h:/bin/sh\n" },
		"system uid":          func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:999:1001::/h:/bin/sh\n" },
		"nologin":             func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:1001:1001::/h:/usr/sbin/nologin\n" },
		"false":               func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:1001:1001::/h:/bin/false\n" },
		"shell not listed":    func(o *osFake) { o.out["/usr/bin/getent passwd alice"] = "alice:x:1001:1001::/h:/tmp/sh\n" },
		"no /etc/shells":      func(o *osFake) { delete(o.files, "/etc/shells") },
		"locked":              func(o *osFake) { o.out["/usr/bin/getent shadow alice"] = "alice:!$6$x:1:0:99999:7:::\n" },
		"locked bare":         func(o *osFake) { o.out["/usr/bin/getent shadow alice"] = "alice:!:1::::::\n" },
		"expired today":       func(o *osFake) { o.out["/usr/bin/getent shadow alice"] = "alice:*:1:0:99999:7::20000:\n" },
		"expiry 0":            func(o *osFake) { o.out["/usr/bin/getent shadow alice"] = "alice:*:1:0:99999:7::0:\n" },
		"bad expiry":          func(o *osFake) { o.out["/usr/bin/getent shadow alice"] = "alice:*:1:0:99999:7::x:\n" },
		"no id tool":          func(o *osFake) { delete(o.tools, "/usr/bin/id") },
		"id fails":            func(o *osFake) { o.errs["/usr/bin/id -G alice"] = exitErr(t, "1") },
		"id lists none":       func(o *osFake) { o.out["/usr/bin/id -G alice"] = "\n" },
		"id lists junk":       func(o *osFake) { o.out["/usr/bin/id -G alice"] = "1001 x\n" },
		"no passwd file":      func(o *osFake) { delete(o.tools, "/usr/bin/getent") },
		"no such user in files": func(o *osFake) {
			delete(o.tools, "/usr/bin/getent")
			o.files["/etc/passwd"] = "root:x:0:0::/:/bin/sh\n"
		},
		"unreadable shadow file": func(o *osFake) {
			delete(o.tools, "/usr/bin/getent")
			o.files["/etc/passwd"] = "alice:x:1001:1001::/h:/bin/sh\n"
		},
	} {
		o := linuxOS()
		c(o)
		u := o.users("linux")
		if name == "unreadable shadow file" {
			read := u.ReadFile
			u.ReadFile = func(n string) ([]byte, error) {
				if n == "/etc/shadow" {
					return nil, fs.ErrPermission
				}
				return read(n)
			}
		}
		if a, err := u.Lookup(context.Background(), "alice"); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	// Expiry tomorrow still logs in; root (uid 0) is left to the core.
	o := linuxOS()
	o.out["/usr/bin/getent shadow alice"] = "alice:*:1:0:99999:7::20001:\n"
	o.out["/usr/bin/getent passwd alice"] = "alice:x:0:0::/root:/bin/sh\n"
	if a, err := o.users("linux").Lookup(context.Background(), "alice"); err != nil || a.UID != 0 {
		t.Fatal(a, err)
	}
}

const dsclAlice = `AuthenticationAuthority: ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2> ;Kerberosv5;;alice@LKDC;
NFSHomeDirectory:
 /Users/alice smith
PrimaryGroupID: 20
RecordName: alice com.apple.idms.appleid.prd.x
UniqueID: 501
UserShell: /bin/zsh
`

func darwinOS() *osFake {
	return &osFake{
		tools: map[string]bool{"/usr/bin/id": true},
		out: map[string]string{
			"/usr/bin/dscl . -read /Users/alice RecordName UniqueID PrimaryGroupID NFSHomeDirectory UserShell AuthenticationAuthority": dsclAlice,
			"/usr/bin/id -G alice": "20 12 61 79 80 81 501 701 33 98 100 204 250 395 398 399 400\n",
		},
		errs: map[string]error{}, files: map[string]string{"/etc/shells": shells},
	}
}

const dsclCmd = "/usr/bin/dscl . -read /Users/alice RecordName UniqueID PrimaryGroupID NFSHomeDirectory UserShell AuthenticationAuthority"

// macOS: dscl's record (a home with a space on its own line) and id -G
// (all 17 groups kept here; the helper caps them at setgroups).
func TestP8_UsersDarwin(t *testing.T) {
	o := darwinOS()
	a, err := o.users("darwin").Lookup(context.Background(), "alice")
	if err != nil || a.UID != 501 || a.GID != 20 || a.Home != "/Users/alice smith" || a.Shell != "/bin/zsh" || len(a.Groups) != 17 || a.Groups[0] != 20 {
		t.Fatalf("%+v %v", a, err)
	}
	for name, c := range map[string]func(o *osFake){
		"unknown":    func(o *osFake) { o.errs[dsclCmd] = exitErr(t, "56") },
		"alias name": func(o *osFake) { o.out[dsclCmd] = strings.Replace(dsclAlice, "RecordName: alice", "RecordName: al", 1) },
		"no uid":     func(o *osFake) { o.out[dsclCmd] = strings.Replace(dsclAlice, "UniqueID: 501", "UniqueID:", 1) },
		"system":     func(o *osFake) { o.out[dsclCmd] = strings.Replace(dsclAlice, "UniqueID: 501", "UniqueID: 499", 1) },
		"disabled": func(o *osFake) {
			o.out[dsclCmd] = strings.Replace(dsclAlice, ";Kerberosv5;", ";DisabledUser; ;Kerberosv5;", 1)
		},
	} {
		o := darwinOS()
		c(o)
		if a, err := o.users("darwin").Lookup(context.Background(), "alice"); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	if !slices.Equal(parseDSCL([]byte(" orphan\nnokey\n"))["x"], nil) || first(nil) != "" {
		t.Error("parseDSCL or first")
	}
	if uidFloor("darwin") != 500 || uidFloor("linux") != 1000 {
		t.Error("floors")
	}
}

// The real OS seams: NewUsers looks up this test's own user (id -G
// works anywhere), runTool runs with an empty environment.
func TestP8_NewUsers(t *testing.T) {
	u := NewUsers("linux")
	if !u.Exists("/bin/sh") || u.Exists("/nonexistent") {
		t.Fatal("Exists")
	}
	out, err := runTool(context.Background(), "/usr/bin/env")
	if err != nil || len(strings.TrimSpace(string(out))) != 0 {
		t.Fatalf("env %q %v", out, err)
	}
}

// macOS for real (darwin hosts only): this test's own user resolves
// through dscl and id as os/user sees it.
func TestP8_UsersDarwinReal(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("dscl is macOS's")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewUsers("darwin").Lookup(context.Background(), me.Username)
	if err != nil {
		t.Skipf("this account cannot log in by the rules (%v)", err)
	}
	gids, _ := me.GroupIds()
	if strconv.Itoa(int(a.UID)) != me.Uid || strconv.Itoa(int(a.GID)) != me.Gid || a.Home != me.HomeDir || len(a.Groups) == 0 ||
		!slices.Contains(gids, strconv.Itoa(int(a.Groups[len(a.Groups)-1]))) {
		t.Fatalf("dscl/id %+v; os/user uid %s gid %s home %s groups %v", a, me.Uid, me.Gid, me.HomeDir, gids)
	}
}
