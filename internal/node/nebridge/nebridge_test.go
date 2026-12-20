package nebridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// These tests also run inside an iOS simulator (scripts/ios/simtest.sh):
// no os/exec, no files outside t.TempDir.

const testStateDir = "/var/mobile/Containers/Shared/AppGroup/x"

// testAuthKey must never show in an error, a log or a status.
const testAuthKey = "lnauth-SECRET-0123456789"

func cfgJSON(extra string) []byte {
	return []byte(`{"v":1,"server_url":"https://user:pw@ctl.example:8443","auth_key":"` + testAuthKey + `","state_dir":"` + testStateDir + `"` + extra + `}`)
}

// nopHost is a Host that records log lines.
type nopHost struct {
	mu   sync.Mutex
	logs []string
}

func (h *nopHost) Log(level int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, fmt.Sprint(level, " ", msg))
}
func (*nopHost) ApplySettings(int32, int64, []byte)     {}
func (*nopHost) SecretGet(string) ([]byte, bool, error) { return nil, false, nil }
func (*nopHost) SecretPut(string, []byte) (bool, error) { return false, nil }
func (*nopHost) SecretReplace(string, []byte) error     { return nil }
func (*nopHost) SecretDelete(string) error              { return nil }

func newBridge() *Bridge { return New(&nopHost{}, Options{}) }

func TestP4_DW_2_3_ParseConfig(t *testing.T) {
	mkey := "mkey:" + strings.Repeat("ab", 32)
	c, err := ParseConfig(cfgJSON(`,"hostname":"phone","force_reauth":true,"forget_server":true,"server_key":"` + mkey + `"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.MTU != DefaultMTU || c.Hostname != "phone" || !c.ForceReauth || !c.ForgetServer || c.ServerKey.String() != mkey || c.AuthKey != testAuthKey {
		t.Fatalf("config %+v", c)
	}
	if c, err := ParseConfig(cfgJSON(`,"mtu":65535`)); err != nil || c.MTU != 65535 || !c.ServerKey.IsZero() {
		t.Fatalf("mtu 65535: %v %v", c, err)
	}
	if _, err := ParseConfig(cfgJSON(`,"mtu":1280`)); err != nil {
		t.Fatalf("mtu 1280: %v", err)
	}
}

func TestP4_DW_2_3_ParseConfigRefusals(t *testing.T) {
	big := cfgJSON(`,"hostname":"` + strings.Repeat("x", 2<<20) + `"`)
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":            {nil, "decode config"},
		"malformed":        {[]byte(`{"v":1,`), "decode config"},
		"unknown field":    {cfgJSON(`,"extra":1`), "unknown field"},
		"tls_ca empty":     {cfgJSON(`,"tls_ca":""`), "tls_ca is empty"},
		"tls_ca no cert":   {cfgJSON(`,"tls_ca":"x"`), "tls_ca: the CA PEM has data that is no PEM block"},
		"tls_ca key":       {cfgJSON(`,"tls_ca":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"`), `not a CERTIFICATE`},
		"tls_ca type":      {cfgJSON(`,"tls_ca":7`), "decode config"},
		"trailing":         {append(cfgJSON(""), "{}"...), "decode config"},
		"v2":               {[]byte(`{"v":2,"server_url":"u","state_dir":"/s"}`), "version 2"},
		"v0":               {[]byte(`{"server_url":"u","state_dir":"/s"}`), "version 0"},
		"no server_url":    {[]byte(`{"v":1,"state_dir":"/s"}`), "no server_url"},
		"relative dir":     {[]byte(`{"v":1,"server_url":"u","state_dir":"s"}`), "not an absolute path"},
		"no dir":           {[]byte(`{"v":1,"server_url":"u"}`), "not an absolute path"},
		"mtu low":          {cfgJSON(`,"mtu":1279`), "mtu 1279"},
		"mtu high":         {cfgJSON(`,"mtu":65536`), "mtu 65536"},
		"mtu negative":     {cfgJSON(`,"mtu":-1`), "mtu -1"},
		"2 MiB":            {big, "over the 1048576-byte limit"},
		"server_key short": {cfgJSON(`,"server_key":"mkey:abcd"`), "decode config"},
		"server_key nokey": {cfgJSON(`,"server_key":"` + strings.Repeat("ab", 32) + `"`), "decode config"},
		"server_key node":  {cfgJSON(`,"server_key":"nodekey:` + strings.Repeat("ab", 32) + `"`), "decode config"},
		"server_key empty": {cfgJSON(`,"server_key":""`), "decode config"},
		"server_key type":  {cfgJSON(`,"server_key":1`), "decode config"},
		"auth_key type":    {[]byte(`{"v":1,"server_url":"u","state_dir":"/s","auth_key":7}`), "decode config"},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := ParseConfig(tc.in)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) || c != (Config{}) {
				t.Fatalf("ParseConfig = %+v, %v; want ErrInvalid with %q", c, err, tc.want)
			}
			if strings.Contains(err.Error(), testAuthKey) {
				t.Fatalf("error %q carries the auth key", err)
			}
		})
	}
}

func TestConfigStringRedacts(t *testing.T) {
	c, err := ParseConfig(cfgJSON(""))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{c.String(), fmt.Sprintf("%v %+v %#v %s", c, c, c, c)} {
		if strings.Contains(s, testAuthKey) || strings.Contains(s, "pw@") || !strings.Contains(s, "AuthKey:[redacted]") {
			t.Fatalf("%q leaks or lacks the mask", s)
		}
	}
	if s := fmt.Sprintf("%#v", c); !strings.HasPrefix(s, "nebridge.Config{") {
		t.Fatalf("GoString %q", s)
	}
	if s := (Config{}).String(); !strings.Contains(s, "AuthKey: ") {
		t.Fatalf("no key: %q", s)
	}
}

func TestP4_DW_2_3_HandlesFromOne(t *testing.T) {
	b := newBridge()
	for want := int32(1); want <= 3; want++ {
		h, err := b.Start(cfgJSON(""))
		if err != nil || h != want {
			t.Fatalf("Start = %d, %v; want %d", h, err, want)
		}
		if err := b.Stop(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Stop(2); err != nil {
		t.Fatal(err)
	}
	if h, _ := b.Start(cfgJSON("")); h != 4 {
		t.Fatalf("handle %d after a stop, want 4 (never reused)", h)
	}
}

func TestP4_DW_2_3_StartRefusalStartsNothing(t *testing.T) {
	b := newBridge()
	if h, err := b.Start([]byte(`{"v":2}`)); h != 0 || Code(err) != CodeInvalid || !strings.HasPrefix(err.Error(), "start: ") {
		t.Fatalf("Start = %d, %v", h, err)
	}
	if len(b.tunnels) != 0 || b.next != 1 {
		t.Fatalf("a refused start left %d tunnels, next %d", len(b.tunnels), b.next)
	}
}

func TestHandlesExhausted(t *testing.T) {
	b := newBridge()
	b.next = math.MaxInt32 - 1
	if h, err := b.Start(cfgJSON("")); err != nil || h != math.MaxInt32-1 {
		t.Fatalf("last handle: %d, %v", h, err)
	}
	if err := b.Stop(math.MaxInt32 - 1); err != nil {
		t.Fatal(err)
	}
	if h, err := b.Start(cfgJSON("")); h != 0 || Code(err) != CodeState || !strings.Contains(err.Error(), "tunnel handles of this process are used") {
		t.Fatalf("Start past the last handle = %d, %v; want ErrState", h, err)
	}
}

func TestP4_DW_2_3_StopTwiceThenNoHandle(t *testing.T) {
	b := newBridge()
	h, _ := b.Start(cfgJSON(""))
	for i := 0; i < 2; i++ {
		if err := b.Stop(h); err != nil {
			t.Fatalf("Stop #%d = %v", i+1, err)
		}
	}
	calls := map[string]error{
		"settings": b.SettingsDone(h, 1, 3, ""),
		"link":     b.LinkChanged(h, []byte(`{}`)),
		"sleep":    b.Sleep(h),
		"wake":     b.Wake(h),
	}
	_, calls["status"] = b.Status(h)
	for name, err := range calls {
		if Code(err) != CodeNoHandle || !strings.Contains(err.Error(), fmt.Sprint(h)) {
			t.Errorf("%s on a stopped handle = %v, want ErrNoHandle", name, err)
		}
	}
	for _, never := range []int32{0, -1, 2, math.MaxInt32} {
		if err := b.Stop(never); Code(err) != CodeNoHandle {
			t.Errorf("Stop(%d) never issued = %v, want ErrNoHandle", never, err)
		}
	}
}

func TestRecordedCallsAndStatus(t *testing.T) {
	b := newBridge()
	h, _ := b.Start(cfgJSON(""))
	if err := b.LinkChanged(h, []byte(`{"v":1,"status":"satisfied"}`)); err != nil {
		t.Fatal(err)
	}
	if err := b.Sleep(h); err != nil {
		t.Fatal(err)
	}
	st := statusOf(t, b, h)
	if !st.Bridge.Sleeping || st.Bridge.LinkChanges != 1 || st.Bridge.Wakes != 0 || st.V != 1 || st.Bridge.Handle != h {
		t.Fatalf("status %+v", st)
	}
	if err := b.Wake(h); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(t, b, h); st.Bridge.Sleeping || st.Bridge.Wakes != 1 || st.Bridge.ServerURL != "https://[redacted]@ctl.example:8443" {
		t.Fatalf("status after wake %+v", st)
	}
	raw, _ := b.Status(h)
	if strings.Contains(string(raw), testAuthKey) || strings.Contains(string(raw), "pw@") {
		t.Fatalf("status %s leaks a secret", raw)
	}
}

func statusOf(t *testing.T, b *Bridge, h int32) status {
	t.Helper()
	raw, err := b.Status(h)
	if err != nil {
		t.Fatal(err)
	}
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return st
}

func TestLinkChangedRefusesBadJSON(t *testing.T) {
	b := newBridge()
	h, _ := b.Start(cfgJSON(""))
	for _, in := range [][]byte{nil, []byte(`{`), []byte(`{} {}`), []byte(`"` + strings.Repeat("x", MaxConfigBytes) + `"`)} {
		if err := b.LinkChanged(h, in); Code(err) != CodeInvalid || !strings.HasPrefix(err.Error(), "link changed: tunnel 1: ") {
			t.Errorf("LinkChanged(%.20q) = %v, want ErrInvalid", in, err)
		}
	}
	if st := statusOf(t, b, h); st.Bridge.LinkChanges != 0 {
		t.Fatalf("refused updates counted: %d", st.Bridge.LinkChanges)
	}
}

func TestSettingsDoneUnknownRequest(t *testing.T) {
	b := newBridge()
	h, _ := b.Start(cfgJSON(""))
	err := b.SettingsDone(h, 42, -1, "boom")
	if Code(err) != CodeInvalid || !strings.Contains(err.Error(), "request 42") {
		t.Fatalf("SettingsDone = %v, want ErrInvalid naming the request", err)
	}
}

func TestCode(t *testing.T) {
	for err, want := range map[error]int32{
		nil:                              0,
		ErrInvalid:                       CodeInvalid,
		fmt.Errorf("x: %w", ErrNoHandle): CodeNoHandle,
		fmt.Errorf("y: %w", ErrState):    CodeState,
		errors.New("anything else"):      CodeInternal,
	} {
		if got := Code(err); got != want {
			t.Errorf("Code(%v) = %d, want %d", err, got, want)
		}
	}
}

func TestVersion(t *testing.T) {
	saved := readBuildInfo
	t.Cleanup(func() { readBuildInfo = saved })
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}, Deps: []*debug.Module{
			{Path: "golang.zx2c4.com/wireguard", Version: "v0.0.0-1"},
			{Path: "tailscale.com", Version: "v1.0.0", Replace: &debug.Module{Path: "../ts", Version: ""}},
			{Path: "other", Version: "v9"},
		}}, true
	}
	if got, want := Version(), "lochness v1.2.3 wireguard-go v0.0.0-1 tailscale.com unknown"; got != want {
		t.Fatalf("Version = %q, want %q", got, want)
	}
	readBuildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if got, want := Version(), "lochness unknown wireguard-go unknown tailscale.com unknown"; got != want {
		t.Fatalf("Version without build info = %q, want %q", got, want)
	}
}

// Concurrent calls on one Bridge are race-free (-race in make test). Only
// one tunnel is live at a time, so a Start racing a live one is refused
// with ErrState and issues no handle.
func TestConcurrentCalls(t *testing.T) {
	b := newBridge()
	var wg sync.WaitGroup
	var started atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 50; j++ {
				h, err := b.Start(cfgJSON(""))
				if Code(err) == CodeState {
					_, _ = b.Status(1) // drop: races a live or stopped tunnel; both outcomes are fine
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				started.Add(1)
				_ = b.LinkChanged(h, []byte(`{}`)) // drop: counted, checked below
				if _, err := b.Status(h); err != nil {
					t.Error(err)
				}
				if err := b.Stop(h); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if n := started.Load(); len(b.tunnels) != 0 || b.next != n+1 || b.live != 0 || n == 0 {
		t.Fatalf("%d tunnels left, next %d, live %d; want 0, %d, 0", len(b.tunnels), b.next, b.live, n+1)
	}
}

// The 1 MiB limit: exactly MaxConfigBytes passes, one byte more is refused,
// for a config and for a path update.
func TestP4_DW_2_3_OneMiBBoundary(t *testing.T) {
	pad := MaxConfigBytes - len(cfgJSON(`,"hostname":""`))
	at := cfgJSON(`,"hostname":"` + strings.Repeat("x", pad) + `"`)
	if len(at) != MaxConfigBytes {
		t.Fatalf("fixture is %d bytes", len(at))
	}
	if _, err := ParseConfig(at); err != nil {
		t.Fatalf("config of exactly %d bytes: %v", MaxConfigBytes, err)
	}
	over := cfgJSON(`,"hostname":"` + strings.Repeat("x", pad+1) + `"`)
	if _, err := ParseConfig(over); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "1048577 bytes, over the 1048576-byte limit") {
		t.Fatalf("config of %d bytes: %v", len(over), err)
	}
	b := newBridge()
	h, _ := b.Start(cfgJSON(""))
	path := func(n int) []byte {
		p := `{"v":1,"status":"unsatisfied","interface":"`
		return []byte(p + strings.Repeat("x", n-len(p)-2) + `"}`)
	}
	if err := b.LinkChanged(h, path(MaxConfigBytes)); err != nil {
		t.Fatalf("path of exactly %d bytes: %v", MaxConfigBytes, err)
	}
	if err := b.LinkChanged(h, path(MaxConfigBytes+1)); Code(err) != CodeInvalid || !strings.Contains(err.Error(), "1048577 bytes") {
		t.Fatalf("path of %d bytes: %v", MaxConfigBytes+1, err)
	}
}
