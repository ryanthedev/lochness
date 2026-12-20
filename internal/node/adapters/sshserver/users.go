package sshserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Account is a local user a session runs as, resolved once per login.
type Account struct {
	Name     string
	UID, GID uint32
	Groups   []uint32 // the supplementary groups, the primary GID first
	Home     string
	Shell    string
}

func (a Account) equal(b Account) bool {
	return a.Name == b.Name && a.UID == b.UID && a.GID == b.GID && slices.Equal(a.Groups, b.Groups) && a.Home == b.Home && a.Shell == b.Shell
}

// ErrRefused is matched by every Lookup error: the account is unknown or
// no one may log in as it. Its text is for the audit line only; the
// client sees the uniform refusal.
var ErrRefused = errors.New("account refused")

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// Users resolves local accounts through the OS's own tools, which see
// directory accounts a CGO_ENABLED=0 os/user would miss: on macOS
// `dscl . -read` and `id -G`, on Linux `getent passwd` and `getent
// shadow` (else /etc/passwd and /etc/shadow) and `id -G`. It refuses an
// account that is unknown, a system account (uid below the floor; uid 0
// is left to the core's AllowRoot check), whose shell is nologin, false
// or not in /etc/shells, that is locked (macOS DisabledUser, a shadow
// password starting with '!'), or whose shadow expiry date has come; and
// any it cannot fully resolve (never an empty group list).
type Users struct {
	GOOS string
	// Run runs an absolute path with args, returning its stdout; the
	// error is an *exec.ExitError when it exits non-zero.
	Run func(ctx context.Context, path string, args ...string) ([]byte, error)
	// ReadFile reads /etc/shells, /etc/passwd and /etc/shadow.
	ReadFile func(name string) ([]byte, error)
	// Exists reports whether a tool's path exists.
	Exists func(name string) bool
	// Now is the clock of shadow expiry dates.
	Now func() time.Time
}

// NewUsers is Users on goos with the real OS.
func NewUsers(goos string) Users {
	return Users{GOOS: goos, Run: runTool, ReadFile: os.ReadFile, Now: time.Now, Exists: func(name string) bool {
		_, err := os.Stat(name)
		return err == nil
	}}
}

// runTool runs path with an empty environment (nothing of the daemon's
// reaches it) and returns its stdout.
func runTool(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{}
	return cmd.Output()
}

// LookupUID is Lookup's uid, under a 5 s bound: core.SSHDeps.LookupUID.
func (u Users) LookupUID(name string) (uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, err := u.Lookup(ctx, name)
	return a.UID, err
}

// uidFloor is the lowest uid of a person's account on goos.
func uidFloor(goos string) uint32 {
	if goos == "darwin" {
		return 500
	}
	return 1000
}

// Lookup resolves name, or refuses it (an error matching ErrRefused).
func (u Users) Lookup(ctx context.Context, name string) (Account, error) {
	var a Account
	var err error
	if u.GOOS == "darwin" {
		a, err = u.darwin(ctx, name)
	} else {
		a, err = u.linux(ctx, name)
	}
	if err != nil {
		return Account{}, err
	}
	if a.UID != 0 && a.UID < uidFloor(u.GOOS) {
		return Account{}, refused("%s is a system account (uid %d)", name, a.UID)
	}
	if a.Shell == "" {
		a.Shell = "/bin/sh"
	}
	if err := u.checkShell(a.Shell); err != nil {
		return Account{}, err
	}
	if !path.IsAbs(a.Home) {
		a.Home = "/"
	}
	if a.Groups, err = u.groups(ctx, name, a.GID); err != nil {
		return Account{}, err
	}
	return a, nil
}

// checkShell refuses nologin and false, and a shell /etc/shells does not list.
func (u Users) checkShell(sh string) error {
	switch path.Base(sh) {
	case "nologin", "false":
		return refused("shell %s refuses logins", sh)
	}
	data, err := u.ReadFile("/etc/shells")
	if err != nil {
		return refused("reading /etc/shells: %v", err)
	}
	for line := range strings.Lines(string(data)) {
		if strings.TrimSpace(line) == sh {
			return nil
		}
	}
	return refused("shell %s is not in /etc/shells", sh)
}

// tool is the first of paths that exists ("" none).
func (u Users) tool(paths ...string) string {
	for _, p := range paths {
		if u.Exists(p) {
			return p
		}
	}
	return ""
}

// groups is name's group list from `id -G`, gid first.
func (u Users) groups(ctx context.Context, name string, gid uint32) ([]uint32, error) {
	id := u.tool("/usr/bin/id", "/bin/id")
	if id == "" {
		return nil, refused("no id tool to list %s's groups", name)
	}
	// name passed wire.CheckSSHUser: it cannot start with '-'.
	out, err := u.Run(ctx, id, "-G", name)
	if err != nil {
		return nil, refused("listing %s's groups: %v", name, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return nil, refused("listing %s's groups: none listed", name)
	}
	gs := []uint32{gid}
	for _, f := range fields {
		g, err := strconv.ParseUint(f, 10, 32)
		if err != nil {
			return nil, refused("listing %s's groups: bad group %q", name, f)
		}
		if !slices.Contains(gs, uint32(g)) {
			gs = append(gs, uint32(g))
		}
	}
	return gs, nil
}

// darwin resolves name from the local directory node.
func (u Users) darwin(ctx context.Context, name string) (Account, error) {
	out, err := u.Run(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+name,
		"RecordName", "UniqueID", "PrimaryGroupID", "NFSHomeDirectory", "UserShell", "AuthenticationAuthority")
	if err != nil {
		return Account{}, refused("no local user %s: %v", name, err)
	}
	attrs := parseDSCL(out)
	if names := attrs["RecordName"]; len(names) == 0 || names[0] != name {
		return Account{}, refused("%s is not a user's short name", name)
	}
	uid, err1 := strconv.ParseUint(first(attrs["UniqueID"]), 10, 32)
	gid, err2 := strconv.ParseUint(first(attrs["PrimaryGroupID"]), 10, 32)
	if err1 != nil || err2 != nil {
		return Account{}, refused("%s has no numeric UniqueID and PrimaryGroupID", name)
	}
	for _, v := range attrs["AuthenticationAuthority"] {
		if strings.Contains(v, ";DisabledUser;") {
			return Account{}, refused("%s is disabled", name)
		}
	}
	return Account{Name: name, UID: uint32(uid), GID: uint32(gid), Home: first(attrs["NFSHomeDirectory"]), Shell: first(attrs["UserShell"])}, nil
}

func first(vs []string) string {
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// parseDSCL parses `dscl -read` output: "Key: v1 v2" on one line, or
// "Key:" followed by one value per indented line (values with spaces).
func parseDSCL(out []byte) map[string][]string {
	attrs := map[string][]string{}
	var key string
	for line := range strings.Lines(string(out)) {
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, " ") {
			if key != "" {
				attrs[key] = append(attrs[key], strings.TrimSpace(line))
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			key = ""
			continue
		}
		key = k
		attrs[k] = append(attrs[k], strings.Fields(v)...)
	}
	return attrs
}

// linux resolves name from getent (else /etc/passwd) and checks its
// shadow entry.
func (u Users) linux(ctx context.Context, name string) (Account, error) {
	getent := u.tool("/usr/bin/getent", "/bin/getent")
	pw, err := u.entry(ctx, getent, "passwd", "/etc/passwd", name)
	if err != nil {
		return Account{}, err
	}
	if len(pw) != 7 {
		return Account{}, refused("%s's passwd entry has %d fields", name, len(pw))
	}
	uid, err1 := strconv.ParseUint(pw[2], 10, 32)
	gid, err2 := strconv.ParseUint(pw[3], 10, 32)
	if err1 != nil || err2 != nil {
		return Account{}, refused("%s's passwd entry has no numeric uid and gid", name)
	}
	sh, err := u.entry(ctx, getent, "shadow", "/etc/shadow", name)
	switch {
	case errors.Is(err, errNoEntry):
		// No shadow entry (a directory account): nothing says it is locked.
	case err != nil:
		return Account{}, err
	default:
		if err := u.checkShadow(name, sh); err != nil {
			return Account{}, err
		}
	}
	return Account{Name: name, UID: uint32(uid), GID: uint32(gid), Home: pw[5], Shell: pw[6]}, nil
}

// errNoEntry: the database has no entry for the name.
var errNoEntry = refused("no entry")

// entry is name's entry in db, from getent (when there is one) or file.
func (u Users) entry(ctx context.Context, getent, db, file, name string) ([]string, error) {
	var data []byte
	if getent != "" {
		out, err := u.Run(ctx, getent, db, name)
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee) && ee.ExitCode() == 2: // getent: key not found
			if db == "passwd" {
				return nil, refused("no user %s", name)
			}
			return nil, errNoEntry
		case err != nil:
			return nil, refused("getent %s %s: %v", db, name, err)
		}
		data = out
	} else {
		out, err := u.ReadFile(file)
		switch {
		case errors.Is(err, fs.ErrNotExist) && db == "shadow":
			return nil, errNoEntry
		case err != nil:
			return nil, refused("reading %s: %v", file, err)
		}
		data = out
	}
	for line := range bytes.Lines(data) {
		f := strings.Split(strings.TrimRight(string(line), "\r\n"), ":")
		if f[0] == name {
			return f, nil
		}
	}
	if db == "passwd" {
		return nil, refused("no user %s", name)
	}
	return nil, errNoEntry
}

// checkShadow refuses a locked password ('!' first) and an account whose
// expiry date (field 8, days since 1970; 0 counts as expired, as shadow(5)
// warns it may be read) has come.
func (u Users) checkShadow(name string, f []string) error {
	if len(f) > 1 && strings.HasPrefix(f[1], "!") {
		return refused("%s is locked", name)
	}
	if len(f) > 7 && f[7] != "" {
		days, err := strconv.ParseInt(f[7], 10, 64)
		if err != nil {
			return refused("%s's shadow expiry %q is not a number", name, f[7])
		}
		if u.Now().Unix()/86400 >= days {
			return refused("%s expired", name)
		}
	}
	return nil
}
