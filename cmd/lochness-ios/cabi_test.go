//go:build cgo && lochnesscabi

package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ryanthedev/lochness/internal/node/nebridge"
)

// Run with: CGO_ENABLED=1 go test -race -tags lochnesscabi ./cmd/lochness-ios

const testAuthKey = "lnauth-SECRET-cabi"

func cfg(extra string) *string {
	// The state dir does not exist, so no tunnel builds a node: nothing
	// touches the network or outlives its test (Status shows start_error).
	s := `{"v":1,"server_url":"https://ctl.example","auth_key":"` + testAuthKey + `","state_dir":"` + noStateDir + `"` + extra + `}`
	return &s
}

// noStateDir is a state dir that does not exist.
const noStateDir = "/nonexistent/lochness-cabi-test"

func ptr(s string) *string { return &s }

// fresh resets the process state and registers the fake callbacks.
func fresh(t *testing.T) {
	t.Helper()
	resetCABI()
	t.Cleanup(resetCABI)
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatalf("lc_set_callbacks = %d", rc)
	}
}

func TestP4_DW_2_3_Version(t *testing.T) {
	resetCABI()
	if v := version(); v != nebridge.Version() || !strings.HasPrefix(v, "lochness ") {
		t.Fatalf("lc_version = %q, want %q", v, nebridge.Version())
	}
	freeNil() // lc_free(NULL) is a no-op
}

func TestP4_DW_2_3_HeaderCodesMatch(t *testing.T) {
	want := []int32{nebridge.CodeInvalid, nebridge.CodeNoHandle, nebridge.CodeState, nebridge.CodeNoCallbacks, nebridge.CodeInternal,
		nebridge.LogDebug, nebridge.LogInfo, nebridge.LogError}
	if got := cCodes(); !slices.Equal(got, want) {
		t.Fatalf("lochness_types.h codes %v, nebridge %v", got, want)
	}
	if !slices.Equal(want[:5], []int32{-1, -2, -3, -4, -5}) {
		t.Fatalf("codes %v, want the ABI table's -1..-5", want[:5])
	}
}

func TestP4_DW_2_3_NoCallbacks(t *testing.T) {
	resetCABI()
	t.Cleanup(resetCABI)
	for name, rc := range map[string]int32{
		"start":    start(cfg("")),
		"settings": settingsDone(1, 1, -1, nil),
		"link":     linkChanged(1, ptr(`{}`)),
		"sleep":    sleep(1),
		"wake":     wake(1),
		"stop":     stop(1),
	} {
		if rc != nebridge.CodeNoCallbacks {
			t.Errorf("%s before lc_set_callbacks = %d, want LC_ENOCALLBACKS", name, rc)
		}
	}
	if s, ok := status(1); ok {
		t.Errorf("lc_status before callbacks = %q, want NULL", s)
	}
	// Each NULL member, and a NULL struct, is refused and registers nothing.
	for _, null := range []int{-2, 0, 1, 2, 3, 4, 5} {
		if rc := setFakeCallbacks(null); rc != nebridge.CodeInvalid {
			t.Errorf("lc_set_callbacks with NULL %d = %d, want LC_EINVAL", null, rc)
		}
	}
	if rc := start(cfg("")); rc != nebridge.CodeNoCallbacks {
		t.Fatalf("start after refused callbacks = %d", rc)
	}
}

func TestP4_DW_2_3_BadConfigsStartNothing(t *testing.T) {
	fresh(t)
	big := `"` + strings.Repeat("x", 2<<20) + `"`
	for name, in := range map[string]*string{
		"NULL":              nil,
		"malformed":         ptr(`{"v":1`),
		"unknown field":     cfg(`,"bogus":true`),
		"v2":                ptr(`{"v":2,"server_url":"u","state_dir":"/s"}`),
		"2 MiB":             cfg(`,"hostname":` + big),
		"malformed key":     cfg(`,"server_key":"mkey:zz"`),
		"key without mkey:": cfg(`,"server_key":"` + strings.Repeat("0", 64) + `"`),
	} {
		if rc := start(in); rc != nebridge.CodeInvalid {
			t.Errorf("%s: lc_start = %d, want LC_EINVAL", name, rc)
		}
	}
	// NULL and 2 MiB are refused at the shim, the rest by nebridge: one
	// line each, none with the auth key.
	logs := takeLogs()
	for line, n := range map[string]int{
		"2 lochness-ios: lc_start: invalid argument: config_json is NULL\n":                        1,
		"2 lochness-ios: lc_start: invalid argument: config_json is over the 1048576-byte limit\n": 1,
		"2 lochness-ios: lc_start: start: invalid argument":                                        5,
	} {
		if got := strings.Count(logs, line); got != n {
			t.Errorf("%d lines %q, want %d", got, line, n)
		}
	}
	if strings.Count(logs, "\n") != 7 || strings.Contains(logs, testAuthKey) {
		t.Fatalf("logs %q: want 7 error lines and no auth key", logs)
	}
	// Nothing started: the first good config gets handle 1.
	if h := start(cfg("")); h != 1 {
		t.Fatalf("first handle after refusals = %d, want 1", h)
	}
}

func TestP4_DW_2_3_HandlesAndStop(t *testing.T) {
	fresh(t)
	// One tunnel at a time (plan row 33): a second lc_start while 1 is
	// live is LC_ESTATE and issues no handle.
	if h1, h2 := start(cfg("")), start(cfg("")); h1 != 1 || h2 != nebridge.CodeState {
		t.Fatalf("handles %d, %d; want 1, LC_ESTATE", h1, h2)
	}
	if rc := linkChanged(1, ptr(`{"v":1,"status":"unsatisfied"}`)); rc != 0 {
		t.Fatalf("lc_link_changed = %d", rc)
	}
	if rc, rc2 := sleep(1), wake(1); rc != 0 || rc2 != 0 {
		t.Fatalf("lc_sleep, lc_wake = %d, %d", rc, rc2)
	}
	js, ok := status(1)
	var st struct {
		V      int                   `json:"v"`
		Bridge nebridge.BridgeStatus `json:"bridge"`
	}
	if !ok || json.Unmarshal([]byte(js), &st) != nil || st.V != 1 || st.Bridge.Handle != 1 || st.Bridge.LinkChanges != 1 || st.Bridge.Wakes != 1 ||
		st.Bridge.StartError == nil || st.Bridge.StartError.Kind != nebridge.StartState || !strings.Contains(st.Bridge.StartError.Message, noStateDir) {
		t.Fatalf("lc_status = %q, %v", js, ok)
	}
	if strings.Contains(js, testAuthKey) {
		t.Fatalf("status %q carries the auth key", js)
	}
	for i := 0; i < 2; i++ {
		if rc := stop(1); rc != 0 {
			t.Fatalf("lc_stop #%d = %d, want 0", i+1, rc)
		}
	}
	for name, rc := range map[string]int32{
		"settings": settingsDone(1, 1, 5, nil),
		"link":     linkChanged(1, ptr(`{}`)),
		"sleep":    sleep(1),
		"wake":     wake(1),
	} {
		if rc != nebridge.CodeNoHandle {
			t.Errorf("%s on a stopped handle = %d, want LC_ENOHANDLE", name, rc)
		}
	}
	if _, ok := status(1); ok {
		t.Error("lc_status on a stopped handle is not NULL")
	}
	if rc := stop(99); rc != nebridge.CodeNoHandle {
		t.Errorf("lc_stop(99) never issued = %d", rc)
	}
	if logs := takeLogs(); !strings.Contains(logs, "2 lochness-ios: lc_status: status: no such tunnel handle 1") ||
		!strings.Contains(logs, "2 lochness-ios: lc_start: start: wrong state: already running: tunnel 1 is live") {
		t.Fatalf("logs %q", logs)
	}
	if got := fakeCtxSeen(); got != fakeCtx() {
		t.Fatalf("log callback got ctx %#x, want %#x", got, fakeCtx())
	}
	if h := start(cfg("")); h != 2 {
		t.Fatalf("handle after stops = %d, want 2", h)
	}
}

func TestSettingsDoneUnknownRequestLogged(t *testing.T) {
	fresh(t)
	h := start(cfg(""))
	if rc := settingsDone(h, 77, 4, ptr("unconfirmed")); rc != nebridge.CodeInvalid {
		t.Fatalf("lc_settings_done = %d, want LC_EINVAL", rc)
	}
	if rc := linkChanged(h, nil); rc != nebridge.CodeInvalid {
		t.Fatalf("lc_link_changed(NULL) = %d, want LC_EINVAL", rc)
	}
	if logs := takeLogs(); !strings.Contains(logs, "lc_settings_done: settings done: tunnel 1: invalid argument: no apply_settings request 77 outstanding") {
		t.Fatalf("logs %q", logs)
	}
}

// A second lc_set_callbacks replaces the set and keeps the bridge (and its
// handles).
func TestSetCallbacksTwiceKeepsBridge(t *testing.T) {
	fresh(t)
	h := start(cfg(""))
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatal(rc)
	}
	if rc := stop(h); rc != 0 {
		t.Fatalf("lc_stop after re-registering = %d", rc)
	}
}

// panicAPI panics in every call.
type panicAPI struct{}

func (panicAPI) Start([]byte) (int32, error)                  { panic("boom start") }
func (panicAPI) SettingsDone(int32, int64, int, string) error { panic("boom settings") }
func (panicAPI) LinkChanged(int32, []byte) error              { panic("boom link") }
func (panicAPI) Sleep(int32) error                            { panic("boom sleep") }
func (panicAPI) Wake(int32) error                             { panic("boom wake") }
func (panicAPI) EmitEvent(int32, []byte) error                { panic("boom emit") }
func (panicAPI) UpdatePrefs(int32, []byte) error              { panic("boom prefs") }
func (panicAPI) Status(int32) ([]byte, error)                 { panic("boom status") }
func (panicAPI) Resolve(int32, string) ([]byte, error)        { panic("boom resolve") }
func (panicAPI) Ping(int32, string, int64) ([]byte, error)    { panic("boom ping") }
func (panicAPI) Stop(int32) error                             { panic("boom stop") }

func TestP4_DW_2_3_PanicIsInternal(t *testing.T) {
	resetCABI()
	t.Cleanup(resetCABI)
	newBridge = func(nebridge.Host) api { return panicAPI{} }
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatal(rc)
	}
	for name, rc := range map[string]int32{
		"lc_start":         start(cfg("")),
		"lc_settings_done": settingsDone(1, 1, -1, nil),
		"lc_link_changed":  linkChanged(1, ptr(`{}`)),
		"lc_sleep":         sleep(1),
		"lc_wake":          wake(1),
		"lc_stop":          stop(1),
	} {
		if rc != nebridge.CodeInternal {
			t.Errorf("%s with a panic = %d, want LC_EINTERNAL", name, rc)
		}
	}
	if _, ok := status(1); ok {
		t.Error("lc_status with a panic is not NULL")
	}
	if _, ok := resolve(1, ptr("x")); ok {
		t.Error("lc_resolve with a panic is not NULL")
	}
	if _, ok := ping(1, ptr("x"), 0); ok {
		t.Error("lc_ping with a panic is not NULL")
	}
	logs := takeLogs()
	for _, fn := range []string{"lc_start", "lc_settings_done", "lc_link_changed", "lc_sleep", "lc_wake", "lc_stop", "lc_status", "lc_resolve", "lc_ping"} {
		if !strings.Contains(logs, fmt.Sprintf("2 lochness-ios: %s: panic: boom", fn)) {
			t.Errorf("no panic line for %s in %q", fn, logs)
		}
	}
	if !strings.Contains(logs, "runtime/debug.Stack") {
		t.Errorf("panic lines carry no stack: %q", logs)
	}
}

// A panic in lc_set_callbacks (here: in the bridge constructor) is
// recovered too. (lc_version has the same guard but no seam to panic.)
func TestPanicInSetCallbacks(t *testing.T) {
	resetCABI()
	t.Cleanup(resetCABI)
	newBridge = func(nebridge.Host) api { panic("boom new") }
	if rc := setFakeCallbacks(-1); rc != nebridge.CodeInternal {
		t.Fatalf("lc_set_callbacks with a panic = %d", rc)
	}
	if logs := takeLogs(); !strings.Contains(logs, "lc_set_callbacks: panic: boom new") {
		t.Fatalf("logs %q", logs)
	}
}

// Concurrent calls are race-free; a start racing a live tunnel is
// LC_ESTATE (one tunnel at a time) and issues no handle.
func TestP4_DW_2_3_Concurrent(t *testing.T) {
	fresh(t)
	var wg sync.WaitGroup
	var started atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 25; j++ {
				h := start(cfg(""))
				if h == nebridge.CodeState {
					continue
				}
				if h <= 0 {
					t.Errorf("lc_start = %d", h)
					return
				}
				started.Add(1)
				if _, ok := status(h); !ok {
					t.Errorf("lc_status(%d) = NULL", h)
				}
				if rc := stop(h); rc != 0 {
					t.Errorf("lc_stop(%d) = %d", h, rc)
				}
			}
		})
	}
	wg.Wait()
	if n := started.Load(); n == 0 {
		t.Fatal("no lc_start succeeded")
	} else if h := start(cfg("")); h != n+1 {
		t.Fatalf("next handle %d, want %d", h, n+1)
	}
	takeLogs() // the refused starts' lines
}

func TestHostApplySettingsAndLog(t *testing.T) {
	fresh(t)
	host.ApplySettings(3, 9, []byte(`{"v":1,"addresses":["100.64.0.1/32"]}`))
	if h, req, js := lastApply(); h != 3 || req != 9 || js != `{"v":1,"addresses":["100.64.0.1/32"]}` {
		t.Fatalf("apply_settings got %d %d %q", h, req, js)
	}
	host.Log(nebridge.LogInfo, "hello")
	if logs := takeLogs(); logs != "1 hello\n" {
		t.Fatalf("logs %q", logs)
	}
	if got := fakeCtxSeen(); got != fakeCtx() {
		t.Fatalf("ctx %#x", got)
	}
}

func TestHostWithoutCallbacks(t *testing.T) {
	resetCABI()
	host.Log(nebridge.LogError, "dropped")
	host.ApplySettings(1, 1, []byte(`{}`))
	if _, _, err := host.SecretGet("a"); err == nil || !strings.Contains(err.Error(), `secret_get "a": no callbacks`) {
		t.Fatalf("SecretGet = %v", err)
	}
	if _, err := host.SecretPut("a", []byte("v")); err == nil || !strings.Contains(err.Error(), `secret_put "a": no callbacks`) {
		t.Fatalf("SecretPut = %v", err)
	}
	if err := host.SecretReplace("a", []byte("v")); err == nil || !strings.Contains(err.Error(), `secret_replace "a": no callbacks`) {
		t.Fatalf("SecretReplace = %v", err)
	}
	if err := host.SecretDelete("a"); err == nil || !strings.Contains(err.Error(), `secret_delete "a": no callbacks`) {
		t.Fatalf("SecretDelete = %v", err)
	}
	if logs := takeLogs(); logs != "" {
		t.Fatalf("logged %q without callbacks", logs)
	}
}

func TestHostSecretGet(t *testing.T) {
	fresh(t)
	for mode, want := range map[int]struct {
		value string
		found bool
		err   string
	}{
		0: {"", false, ""},
		1: {"value-of-k", true, ""},
		2: {"", false, `secret_get "k": found, but the value is NULL`},
		3: {"", false, `secret_get "k": failed with -7`},
		4: {"", false, ""},
	} {
		setSecretFakes(mode, 0)
		v, found, err := host.SecretGet("k")
		if string(v) != want.value || found != want.found || fmt.Sprint(err) != map[bool]string{true: "<nil>", false: want.err}[want.err == ""] {
			t.Errorf("mode %d: SecretGet = %q, %v, %v; want %+v", mode, v, found, err, want)
		}
	}
}

func TestHostSecretPut(t *testing.T) {
	fresh(t)
	for rc, want := range map[int32]struct {
		exists bool
		err    string
	}{
		0:  {false, ""},
		1:  {true, ""},
		-3: {false, `secret_put "k": failed with -3`},
		2:  {false, `secret_put "k": failed with 2`},
	} {
		setSecretFakes(0, rc)
		exists, err := host.SecretPut("k", []byte("s3cret"))
		if exists != want.exists || (err == nil) != (want.err == "") || (err != nil && err.Error() != want.err) {
			t.Errorf("rc %d: SecretPut = %v, %v; want %+v", rc, exists, err, want)
		}
		if got := lastPut(); got != "k=s3cret" {
			t.Errorf("secret_put got %q", got)
		}
	}
	setSecretFakes(0, 0)
	if _, err := host.SecretPut("k", []byte("a\x00b")); err == nil || !strings.Contains(err.Error(), "NUL byte") {
		t.Fatalf("SecretPut with NUL = %v", err)
	}
	if got := lastPut(); got != "" {
		t.Fatalf("a refused value reached secret_put: %q", got)
	}
	if exists, err := host.SecretPut("k", nil); err != nil || exists || lastPut() != "k=" {
		t.Fatalf("empty value: %v %v %q", exists, err, lastPut())
	}
}

// recAPI records what reaches the bridge.
type recAPI struct {
	mu                            sync.Mutex
	starts, links, emitted, prefs []int // argument lengths
	errs                          []string
	pings                         []int64 // timeouts
}

func (r *recAPI) Start(b []byte) (int32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts = append(r.starts, len(b))
	return 1, nil
}

func (r *recAPI) SettingsDone(_ int32, _ int64, _ int, errText string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, errText)
	return nil
}

func (r *recAPI) LinkChanged(_ int32, b []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links = append(r.links, len(b))
	return nil
}

func (*recAPI) Sleep(int32) error            { return nil }
func (*recAPI) Wake(int32) error             { return nil }
func (r *recAPI) EmitEvent(h int32, b []byte) error {
	if h == 99 {
		return fmt.Errorf("emit event: %w %d", nebridge.ErrNoHandle, h)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.emitted = append(r.emitted, len(b))
	return nil
}
func (r *recAPI) UpdatePrefs(h int32, b []byte) error {
	if h == 99 {
		return fmt.Errorf("update prefs: %w %d", nebridge.ErrNoHandle, h)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prefs = append(r.prefs, len(b))
	return nil
}
func (*recAPI) Status(int32) ([]byte, error) { return []byte(`{}`), nil }
func (*recAPI) Resolve(h int32, name string) ([]byte, error) {
	if h == 99 {
		return nil, fmt.Errorf("resolve: %w %d", nebridge.ErrNoHandle, h)
	}
	return []byte(`{"v":1,"name":"` + name + `"}`), nil
}
func (r *recAPI) Ping(h int32, target string, timeoutMS int64) ([]byte, error) {
	switch {
	case h == 99:
		return nil, fmt.Errorf("ping: %w %d", nebridge.ErrNoHandle, h)
	case timeoutMS < 0:
		return nil, fmt.Errorf("ping: %w: negative timeout_ms %d", nebridge.ErrInvalid, timeoutMS)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pings = append(r.pings, timeoutMS)
	return []byte(fmt.Sprintf(`{"v":1,"peer_name":%q,"kind":"direct","latency_ms":1.5}`, target)), nil
}
func (*recAPI) Stop(int32) error { return nil }

// freshRec is fresh with a recAPI as the bridge.
func freshRec(t *testing.T) *recAPI {
	t.Helper()
	resetCABI()
	t.Cleanup(resetCABI)
	rec := &recAPI{}
	newBridge = func(nebridge.Host) api { return rec }
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatalf("lc_set_callbacks = %d", rc)
	}
	return rec
}

// config_json and path_json are bounded at the shim: over 1 MiB (even
// unterminated, read no further than 1 MiB + 1) or NULL is LC_EINVAL,
// logged once, and never reaches the bridge; exactly 1 MiB is handed over
// whole.
func TestP4_DW_2_3_JSONArgsBoundedAtShim(t *testing.T) {
	rec := freshRec(t)
	const max = nebridge.MaxConfigBytes
	for name, rc := range map[string]int32{
		"start 1 MiB + 1":               startBuf(max+1, true),
		"start 1 MiB + 1, unterminated": startBuf(max+1, false),
		"start 2 MiB, unterminated":     startBuf(2*max, false),
		"start NULL":                    start(nil),
		"link 1 MiB + 1":                linkChangedBuf(1, max+1, true),
		"link 1 MiB + 1, unterminated":  linkChangedBuf(1, max+1, false),
		"link NULL":                     linkChanged(1, nil),
	} {
		if rc != nebridge.CodeInvalid {
			t.Errorf("%s = %d, want LC_EINVAL", name, rc)
		}
	}
	if len(rec.starts) != 0 || len(rec.links) != 0 {
		t.Fatalf("refused arguments reached the bridge: starts %v, links %v", rec.starts, rec.links)
	}
	logs := takeLogs()
	for line, n := range map[string]int{
		"2 lochness-ios: lc_start: invalid argument: config_json is over the 1048576-byte limit\n":      3,
		"2 lochness-ios: lc_start: invalid argument: config_json is NULL\n":                             1,
		"2 lochness-ios: lc_link_changed: invalid argument: path_json is over the 1048576-byte limit\n": 2,
		"2 lochness-ios: lc_link_changed: invalid argument: path_json is NULL\n":                        1,
	} {
		if got := strings.Count(logs, line); got != n {
			t.Errorf("%d lines %q, want %d", got, line, n)
		}
	}
	if strings.Count(logs, "\n") != 7 {
		t.Fatalf("logs %q: want 7 lines, one per refusal", logs)
	}

	// Exactly 1 MiB, and empty, pass the shim whole and log nothing.
	if h := startBuf(max, true); h != 1 {
		t.Fatalf("lc_start of exactly 1 MiB = %d, want the stub's handle 1", h)
	}
	if rc := linkChangedBuf(1, max, true); rc != 0 {
		t.Fatalf("lc_link_changed of exactly 1 MiB = %d", rc)
	}
	if h := start(ptr("")); h != 1 {
		t.Fatalf("lc_start of \"\" = %d", h)
	}
	if !slices.Equal(rec.starts, []int{max, 0}) || !slices.Equal(rec.links, []int{max}) {
		t.Fatalf("bridge got starts %v, links %v; want [%d 0], [%d]", rec.starts, rec.links, max, max)
	}
	if logs := takeLogs(); logs != "" {
		t.Fatalf("accepted arguments logged %q", logs)
	}
}

// Exactly 1 MiB passes the shim on the shipped bridge too (nebridge then
// judges the content: here a valid config, so a tunnel starts).
func TestP4_DW_2_3_OneMiBConfigStarts(t *testing.T) {
	fresh(t)
	base := *cfg(`,"hostname":""`)
	pad := strings.Repeat("x", nebridge.MaxConfigBytes-len(base))
	at := *cfg(`,"hostname":"` + pad + `"`)
	if len(at) != nebridge.MaxConfigBytes {
		t.Fatalf("fixture is %d bytes", len(at))
	}
	if h := start(&at); h != 1 {
		t.Fatalf("lc_start of a valid 1 MiB config = %d, logs %q", h, takeLogs())
	}
	over := *cfg(`,"hostname":"` + pad + `x"`)
	if rc := start(&over); rc != nebridge.CodeInvalid {
		t.Fatalf("lc_start of 1 MiB + 1 = %d", rc)
	}
	if logs := takeLogs(); !strings.Contains(logs, "config_json is over the 1048576-byte limit") || strings.Contains(logs, testAuthKey) {
		t.Fatalf("logs %q", logs)
	}
}

// lc_settings_done's err: NULL is "", up to 4 KiB is kept, longer (even
// unterminated) is cut at 4 KiB, without a partial UTF-8 sequence, and
// marked; it still reaches the bridge.
func TestSettingsDoneErrTextBounded(t *testing.T) {
	rec := freshRec(t)
	x := strings.Repeat("x", MaxErrTextBytes)
	cut := strings.Repeat("x", MaxErrTextBytes-1) + "\u00e9" // é straddles the cut
	for _, rc := range []int32{
		settingsDone(1, 1, -1, nil),
		settingsDone(1, 1, 4, ptr("unconfirmed")),
		settingsDoneBuf(1, MaxErrTextBytes, true),
		settingsDoneBuf(1, MaxErrTextBytes+1, false),
		settingsDone(1, 1, -1, &cut),
	} {
		if rc != 0 {
			t.Fatalf("lc_settings_done = %d", rc)
		}
	}
	want := []string{"", "unconfirmed", x, x + " [truncated]", x[1:] + " [truncated]"}
	if !slices.Equal(rec.errs, want) {
		t.Fatalf("bridge got %d errs (lengths %v), want lengths %v", len(rec.errs), lens(rec.errs), lens(want))
	}
}

func lens(ss []string) []int {
	out := make([]int, len(ss))
	for i, s := range ss {
		out[i] = len(s)
	}
	return out
}

// lc_zero (lc_wipe's zeroing) clears exactly strlen bytes. That the
// stores survive the free in lc_wipe rests on the volatile pointer, which
// no runtime test can observe.
func TestLcZeroClearsExactlyStrlen(t *testing.T) {
	for in, want := range map[string]string{
		"s3cret\x00guard": "\x00\x00\x00\x00\x00\x00\x00guard",
		"\x00a":           "\x00a",
		"k\x00":           "\x00\x00",
	} {
		if got := string(zeroed([]byte(in))); got != want {
			t.Errorf("lc_zero(%q) left %q, want %q", in, got, want)
		}
	}
}

// DW-1.9: secret_replace gets the name and value (as a C string) and
// its code maps to an error; a NUL byte never reaches it.
func TestP3_DW_1_9_HostSecretReplace(t *testing.T) {
	fresh(t)
	for rc, want := range map[int32]string{0: "", -3: `secret_replace "k": failed with -3`, 1: `secret_replace "k": failed with 1`} {
		setReplaceDelete(rc, 0)
		err := host.SecretReplace("k", []byte("s3cret"))
		if (err == nil) != (want == "") || (err != nil && err.Error() != want) {
			t.Errorf("rc %d: SecretReplace = %v; want %q", rc, err, want)
		}
		if got := lastReplace(); got != "k=s3cret" {
			t.Errorf("secret_replace got %q", got)
		}
	}
	setReplaceDelete(0, 0)
	if err := host.SecretReplace("k", []byte("a\x00b")); err == nil || !strings.Contains(err.Error(), "NUL byte") || lastReplace() != "" {
		t.Fatalf("SecretReplace with NUL = %v, reached %q", err, lastReplace())
	}
}

// DW-1.9: secret_delete gets the name; 0 (deleted, or no such item) is
// success, any other code an error.
func TestP3_DW_1_9_HostSecretDelete(t *testing.T) {
	fresh(t)
	for rc, want := range map[int32]string{0: "", -2: `secret_delete "lochness.node.next": failed with -2`} {
		setReplaceDelete(0, rc)
		err := host.SecretDelete("lochness.node.next")
		if (err == nil) != (want == "") || (err != nil && err.Error() != want) {
			t.Errorf("rc %d: SecretDelete = %v; want %q", rc, err, want)
		}
		if got := lastDelete(); got != "lochness.node.next" {
			t.Errorf("secret_delete got %q", got)
		}
	}
}

// DW-1.9: the ABI version was bumped for the new callbacks, and
// lc_abi_version reports the header's.
func TestP3_DW_1_9_ABIVersion(t *testing.T) {
	if got := abiVersion(); got != 2 || got != headerABIVersion() {
		t.Fatalf("lc_abi_version = %d, LC_ABI_VERSION %d; want 2", got, headerABIVersion())
	}
}

// lc_resolve: NULL before callbacks; the name reaches the bridge and its
// JSON comes back; a NULL name, one over 253 bytes (even unterminated,
// read no further than 254) or a bridge error is NULL and logged.
func TestP4_DW_9_LCResolve(t *testing.T) {
	resetCABI()
	if _, ok := resolve(1, ptr("peer")); ok {
		t.Fatal("lc_resolve before callbacks is not NULL")
	}
	freshRec(t)
	takeLogs()
	if js, ok := resolve(1, ptr("peer")); !ok || js != `{"v":1,"name":"peer"}` {
		t.Fatalf("lc_resolve = %q %v", js, ok)
	}
	if !resolveBuf(1, nebridge.MaxNameBytes, true) {
		t.Fatal("a 253-byte name was refused")
	}
	for name, ok := range map[string]bool{
		"NULL":                resolveOK(resolve(1, nil)),
		"254 bytes":           resolveBuf(1, nebridge.MaxNameBytes+1, true),
		"1 KiB, unterminated": resolveBuf(1, 1024, false),
		"no handle":           resolveOK(resolve(99, ptr("peer"))),
	} {
		if ok {
			t.Errorf("lc_resolve with %s is not NULL", name)
		}
	}
	logs := takeLogs()
	for _, want := range []string{"lc_resolve: invalid argument: name is NULL", "lc_resolve: invalid argument: name is over the 253-byte limit",
		"lc_resolve: resolve: no such tunnel handle 99"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %q: %q", want, logs)
		}
	}
}

func resolveOK(_ string, ok bool) bool { return ok }

// lc_ping: NULL before callbacks; the target and timeout reach the
// bridge and its JSON comes back; a NULL target, one over 253 bytes (even
// unterminated, read no further than 254) or a bridge error (a negative
// timeout, no handle) is NULL and logged.
func TestLCPing(t *testing.T) {
	resetCABI()
	if _, ok := ping(1, ptr("peer"), 0); ok {
		t.Fatal("lc_ping before callbacks is not NULL")
	}
	rec := freshRec(t)
	takeLogs()
	if js, ok := ping(1, ptr("100.64.0.9"), 250); !ok || js != `{"v":1,"peer_name":"100.64.0.9","kind":"direct","latency_ms":1.5}` {
		t.Fatalf("lc_ping = %q %v", js, ok)
	}
	if !pingBuf(1, nebridge.MaxNameBytes, true) {
		t.Fatal("a 253-byte target was refused")
	}
	for name, ok := range map[string]bool{
		"NULL":                resolveOK(ping(1, nil, 0)),
		"254 bytes":           pingBuf(1, nebridge.MaxNameBytes+1, true),
		"1 KiB, unterminated": pingBuf(1, 1024, false),
		"negative timeout":    resolveOK(ping(1, ptr("peer"), -1)),
		"no handle":           resolveOK(ping(99, ptr("peer"), 0)),
	} {
		if ok {
			t.Errorf("lc_ping with %s is not NULL", name)
		}
	}
	rec.mu.Lock()
	pings := slices.Clone(rec.pings)
	rec.mu.Unlock()
	if !slices.Equal(pings, []int64{250, 0}) {
		t.Errorf("timeouts that reached the bridge: %v, want [250 0]", pings)
	}
	logs := takeLogs()
	for _, want := range []string{"lc_ping: invalid argument: target is NULL", "lc_ping: invalid argument: target is over the 253-byte limit",
		"lc_ping: ping: invalid argument: negative timeout_ms -1", "lc_ping: ping: no such tunnel handle 99"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %q: %q", want, logs)
		}
	}
}

// DW-3.3: lc_emit_event keeps LC_ABI_VERSION == 2, refuses calls before
// callbacks, rejects NULL / oversized / unterminated payloads, recovers
// panics, and is race-safe under concurrent calls.
func TestDW_3_3_EmitEventCABI(t *testing.T) {
	if got := abiVersion(); got != 2 || got != headerABIVersion() {
		t.Fatalf("lc_abi_version = %d, LC_ABI_VERSION %d; want 2", got, headerABIVersion())
	}
	resetCABI()
	t.Cleanup(resetCABI)
	if rc := emitEvent(1, ptr(`{"v":1,"kind":"footprint"}`)); rc != nebridge.CodeNoCallbacks {
		t.Fatalf("lc_emit_event before callbacks = %d, want LC_ENOCALLBACKS", rc)
	}

	// Panic recovery returns LC_EINTERNAL.
	newBridge = func(nebridge.Host) api { return panicAPI{} }
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatal(rc)
	}
	if rc := emitEvent(1, ptr(`{"v":1,"kind":"footprint"}`)); rc != nebridge.CodeInternal {
		t.Fatalf("lc_emit_event panic = %d, want LC_EINTERNAL", rc)
	}

	// Normal + invalid + concurrent calls.
	rec := freshRec(t)
	takeLogs()
	ev := `{"v":1,"kind":"reasserting","detail":"control stream live","metrics":{"reasserting":0,"duration_ms":420}}`
	if rc := emitEvent(1, ptr(ev)); rc != 0 {
		t.Fatalf("lc_emit_event valid = %d, want 0", rc)
	}
	for name, rc := range map[string]int32{
		"NULL":                  emitEvent(1, nil),
		"over 1 MiB":            emitEventBuf(1, nebridge.MaxConfigBytes+1, true),
		"over 1 MiB unterminat": emitEventBuf(1, nebridge.MaxConfigBytes+16, false),
	} {
		if rc != nebridge.CodeInvalid {
			t.Errorf("%s: lc_emit_event = %d, want LC_EINVAL", name, rc)
		}
	}
	if rc := emitEvent(99, ptr(ev)); rc != nebridge.CodeNoHandle {
		t.Fatalf("unknown handle: lc_emit_event = %d, want LC_ENOHANDLE", rc)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rc := emitEvent(1, ptr(ev)); rc != 0 {
				t.Errorf("concurrent lc_emit_event = %d", rc)
			}
		}()
	}
	wg.Wait()
	rec.mu.Lock()
	gotCount := len(rec.emitted)
	rec.mu.Unlock()
	if gotCount != 9 {
		t.Fatalf("recorded %d emitted events, want 9", gotCount)
	}
}

// DW-5.1: lc_update_prefs keeps LC_ABI_VERSION == 2, refuses calls before
// callbacks, rejects NULL / oversized / unterminated payloads, recovers
// panics, and is race-safe under concurrent calls.
func TestDW_5_1_UpdatePrefsCABI(t *testing.T) {
	if got := abiVersion(); got != 2 || got != headerABIVersion() {
		t.Fatalf("lc_abi_version = %d, LC_ABI_VERSION %d; want 2", got, headerABIVersion())
	}
	resetCABI()
	t.Cleanup(resetCABI)
	if rc := updatePrefs(1, ptr(`{"v":1,"exit_node":"exit","accept_routes":true}`)); rc != nebridge.CodeNoCallbacks {
		t.Fatalf("lc_update_prefs before callbacks = %d, want LC_ENOCALLBACKS", rc)
	}

	// Panic recovery returns LC_EINTERNAL.
	newBridge = func(nebridge.Host) api { return panicAPI{} }
	if rc := setFakeCallbacks(-1); rc != 0 {
		t.Fatal(rc)
	}
	if rc := updatePrefs(1, ptr(`{"v":1,"exit_node":""}`)); rc != nebridge.CodeInternal {
		t.Fatalf("lc_update_prefs panic = %d, want LC_EINTERNAL", rc)
	}

	// Normal + invalid + concurrent calls.
	rec := freshRec(t)
	takeLogs()
	prefs := `{"v":1,"exit_node":"exit","accept_routes":true}`
	if rc := updatePrefs(1, ptr(prefs)); rc != 0 {
		t.Fatalf("lc_update_prefs valid = %d, want 0", rc)
	}
	for name, rc := range map[string]int32{
		"NULL":                   updatePrefs(1, nil),
		"over 1 MiB":             updatePrefsBuf(1, nebridge.MaxConfigBytes+1, true),
		"over 1 MiB unterminate": updatePrefsBuf(1, nebridge.MaxConfigBytes+16, false),
	} {
		if rc != nebridge.CodeInvalid {
			t.Errorf("%s: lc_update_prefs = %d, want LC_EINVAL", name, rc)
		}
	}
	if rc := updatePrefs(99, ptr(prefs)); rc != nebridge.CodeNoHandle {
		t.Fatalf("unknown handle: lc_update_prefs = %d, want LC_ENOHANDLE", rc)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rc := updatePrefs(1, ptr(prefs)); rc != 0 {
				t.Errorf("concurrent lc_update_prefs = %d", rc)
			}
		}()
	}
	wg.Wait()
	rec.mu.Lock()
	gotCount := len(rec.prefs)
	rec.mu.Unlock()
	if gotCount != 9 {
		t.Fatalf("recorded %d prefs updates, want 9", gotCount)
	}
}
