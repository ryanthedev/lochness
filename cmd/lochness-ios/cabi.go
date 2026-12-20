//go:build cgo

package main

// The preamble holds only declarations and static definitions: a file
// with //export has it copied into two C files ($GOROOT/src/cmd/cgo/doc.go).
// It includes lochness_types.h, never lochness.h (whose const prototypes
// would clash with cgo's own).

/*
#include <stdlib.h>
#include <string.h>
#include "lochness_types.h"
#include "cabi_wipe.h"

static void lc_call_log(lc_log_fn f, void *ctx, int32_t level, const char *msg) { f(ctx, level, msg); }
static void lc_call_apply_settings(lc_apply_settings_fn f, void *ctx, int32_t h, int64_t req_id, const char *js) { f(ctx, h, req_id, js); }
static char *lc_call_secret_get(lc_secret_get_fn f, void *ctx, const char *name, int32_t *found) { return f(ctx, name, found); }
static int32_t lc_call_secret_put(lc_secret_put_fn f, void *ctx, const char *name, const char *value) { return f(ctx, name, value); }
static int32_t lc_call_secret_replace(lc_secret_replace_fn f, void *ctx, const char *name, const char *value) { return f(ctx, name, value); }
static int32_t lc_call_secret_delete(lc_secret_delete_fn f, void *ctx, const char *name) { return f(ctx, name); }
*/
import "C"

import (
	"bytes"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ryanthedev/lochness/internal/node/nebridge"
)

// api is the part of *nebridge.Bridge the exports call.
type api interface {
	Start(configJSON []byte) (int32, error)
	SettingsDone(h int32, reqID int64, fd int, errText string) error
	LinkChanged(h int32, pathJSON []byte) error
	Sleep(h int32) error
	Wake(h int32) error
	EmitEvent(h int32, eventJSON []byte) error
	UpdatePrefs(h int32, prefsJSON []byte) error
	Status(h int32) ([]byte, error)
	Resolve(h int32, name string) ([]byte, error)
	Ping(h int32, target string, timeoutMS int64) ([]byte, error)
	Stop(h int32) error
}

var (
	// host carries the callbacks of the last good lc_set_callbacks.
	host = &cgoHost{}
	// newBridge builds the process's bridge at the first good
	// lc_set_callbacks; the lochnesscabi test support replaces it.
	newBridge = func(h nebridge.Host) api { return nebridge.New(h, nebridge.Options{}) }

	bridgeMu sync.Mutex
	bridge   api // nil until lc_set_callbacks succeeds
)

// current returns the bridge, or nil before lc_set_callbacks succeeded.
func current() api {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	return bridge
}

// errNoCallbacks is the host's answer before lc_set_callbacks succeeded.
var errNoCallbacks = errors.New("no callbacks registered (lc_set_callbacks)")

// guard is deferred by every export that returns a value: it recovers a
// panic, logs it with its stack, and sets *out to fail.
func guard[T any](fn string, out *T, fail T) {
	if r := recover(); r != nil {
		host.Log(nebridge.LogError, fmt.Sprintf("lochness-ios: %s: panic: %v\n%s", fn, r, debug.Stack()))
		*out = fail
	}
}

// result logs a failed call's error, prefixed with its function, and
// returns the error's code (0 for nil).
func result(fn string, err error) C.int32_t {
	if err != nil {
		host.Log(nebridge.LogError, "lochness-ios: "+fn+": "+err.Error())
	}
	return C.int32_t(nebridge.Code(err))
}

// MaxErrTextBytes caps lc_settings_done's err; a longer one is truncated.
const MaxErrTextBytes = 4 << 10

// jsonArg copies the JSON argument p (named arg) once, after a strnlen
// bounded at nebridge.MaxConfigBytes+1: NULL or a longer one is refused
// with ErrInvalid before anything is copied, so an oversized C buffer is
// never read past the limit or duplicated in the extension's memory.
// nebridge keeps its own check for Go callers.
func jsonArg(arg string, p *C.char) ([]byte, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: %s is NULL", nebridge.ErrInvalid, arg)
	}
	n := C.strnlen(p, nebridge.MaxConfigBytes+1)
	if n > nebridge.MaxConfigBytes {
		return nil, fmt.Errorf("%w: %s is over the %d-byte limit", nebridge.ErrInvalid, arg, nebridge.MaxConfigBytes)
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), nil
}

// errTextArg copies lc_settings_done's err: NULL is "" (applied), and one
// over MaxErrTextBytes is cut there (a partial UTF-8 sequence dropped) and
// marked, not refused, so Swift's failure still answers its request.
func errTextArg(p *C.char) string {
	if p == nil {
		return ""
	}
	n := C.strnlen(p, MaxErrTextBytes+1)
	if n <= MaxErrTextBytes {
		return C.GoStringN(p, C.int(n))
	}
	return strings.ToValidUTF8(C.GoStringN(p, MaxErrTextBytes), "") + " [truncated]"
}

//export lc_set_callbacks
func lc_set_callbacks(cb *C.lc_callbacks, ctx unsafe.Pointer) (rc C.int32_t) {
	defer guard("lc_set_callbacks", &rc, C.LC_EINTERNAL)
	if cb == nil || cb.log == nil || cb.apply_settings == nil || cb.secret_get == nil || cb.secret_put == nil ||
		cb.secret_replace == nil || cb.secret_delete == nil {
		return result("lc_set_callbacks", fmt.Errorf("%w: NULL callbacks or a NULL member", nebridge.ErrInvalid))
	}
	host.cbs.Store(&callbacks{cb: *cb, ctx: ctx})
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if bridge == nil {
		bridge = newBridge(host)
	}
	return 0
}

//export lc_start
func lc_start(configJSON *C.char) (rc C.int32_t) {
	defer guard("lc_start", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	cfg, err := jsonArg("config_json", configJSON)
	if err != nil {
		return result("lc_start", err)
	}
	h, err := b.Start(cfg)
	if err != nil {
		return result("lc_start", err)
	}
	return C.int32_t(h)
}

//export lc_settings_done
func lc_settings_done(h C.int32_t, reqID C.int64_t, tunFD C.int32_t, errText *C.char) (rc C.int32_t) {
	defer guard("lc_settings_done", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	return result("lc_settings_done", b.SettingsDone(int32(h), int64(reqID), int(tunFD), errTextArg(errText)))
}

//export lc_link_changed
func lc_link_changed(h C.int32_t, pathJSON *C.char) (rc C.int32_t) {
	defer guard("lc_link_changed", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	path, err := jsonArg("path_json", pathJSON)
	if err != nil {
		return result("lc_link_changed", err)
	}
	return result("lc_link_changed", b.LinkChanged(int32(h), path))
}

//export lc_sleep
func lc_sleep(h C.int32_t) (rc C.int32_t) {
	defer guard("lc_sleep", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	return result("lc_sleep", b.Sleep(int32(h)))
}

//export lc_wake
func lc_wake(h C.int32_t) (rc C.int32_t) {
	defer guard("lc_wake", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	return result("lc_wake", b.Wake(int32(h)))
}

//export lc_emit_event
func lc_emit_event(h C.int32_t, eventJSON *C.char) (rc C.int32_t) {
	defer guard("lc_emit_event", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	ev, err := jsonArg("event_json", eventJSON)
	if err != nil {
		return result("lc_emit_event", err)
	}
	return result("lc_emit_event", b.EmitEvent(int32(h), ev))
}

//export lc_update_prefs
func lc_update_prefs(h C.int32_t, prefsJSON *C.char) (rc C.int32_t) {
	defer guard("lc_update_prefs", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	prefs, err := jsonArg("prefs_json", prefsJSON)
	if err != nil {
		return result("lc_update_prefs", err)
	}
	return result("lc_update_prefs", b.UpdatePrefs(int32(h), prefs))
}

//export lc_status
func lc_status(h C.int32_t) (p *C.char) {
	defer guard("lc_status", &p, nil)
	b := current()
	if b == nil {
		return nil
	}
	js, err := b.Status(int32(h))
	if err != nil {
		result("lc_status", err)
		return nil
	}
	return C.CString(string(js))
}

// nameArg copies a name argument (lc_resolve's name, lc_ping's target;
// arg names it) after a strnlen bounded at nebridge.MaxNameBytes+1: NULL
// or a longer one is ErrInvalid, read no further than the limit.
func nameArg(arg string, p *C.char) (string, error) {
	if p == nil {
		return "", fmt.Errorf("%w: %s is NULL", nebridge.ErrInvalid, arg)
	}
	n := C.strnlen(p, nebridge.MaxNameBytes+1)
	if n > nebridge.MaxNameBytes {
		return "", fmt.Errorf("%w: %s is over the %d-byte limit", nebridge.ErrInvalid, arg, nebridge.MaxNameBytes)
	}
	return C.GoStringN(p, C.int(n)), nil
}

//export lc_resolve
func lc_resolve(h C.int32_t, name *C.char) (p *C.char) {
	defer guard("lc_resolve", &p, nil)
	b := current()
	if b == nil {
		return nil
	}
	n, err := nameArg("name", name)
	if err == nil {
		var js []byte
		if js, err = b.Resolve(int32(h), n); err == nil {
			return C.CString(string(js))
		}
	}
	result("lc_resolve", err)
	return nil
}

//export lc_ping
func lc_ping(h C.int32_t, target *C.char, timeoutMS C.int64_t) (p *C.char) {
	defer guard("lc_ping", &p, nil)
	b := current()
	if b == nil {
		return nil
	}
	tg, err := nameArg("target", target)
	if err == nil {
		var js []byte
		if js, err = b.Ping(int32(h), tg, int64(timeoutMS)); err == nil {
			return C.CString(string(js))
		}
	}
	result("lc_ping", err)
	return nil
}

//export lc_stop
func lc_stop(h C.int32_t) (rc C.int32_t) {
	defer guard("lc_stop", &rc, C.LC_EINTERNAL)
	b := current()
	if b == nil {
		return C.LC_ENOCALLBACKS
	}
	return result("lc_stop", b.Stop(int32(h)))
}

//export lc_version
func lc_version() (p *C.char) {
	defer guard("lc_version", &p, nil)
	return C.CString(nebridge.Version())
}

//export lc_abi_version
func lc_abi_version() C.int32_t { return C.LC_ABI_VERSION }

//export lc_free
func lc_free(p *C.char) { C.free(unsafe.Pointer(p)) }

// callbacks is one registered lc_callbacks set and its ctx.
type callbacks struct {
	cb  C.lc_callbacks
	ctx unsafe.Pointer
}

// cgoHost is nebridge.Host over the registered C callbacks.
type cgoHost struct{ cbs atomic.Pointer[callbacks] }

var _ nebridge.Host = (*cgoHost)(nil)

// Log sends msg to the log callback; without one it is dropped.
func (h *cgoHost) Log(level int, msg string) {
	c := h.cbs.Load()
	if c == nil {
		return
	}
	cs := C.CString(msg)
	defer C.free(unsafe.Pointer(cs))
	C.lc_call_log(c.cb.log, c.ctx, C.int32_t(level), cs)
}

// ApplySettings hands settingsJSON to Swift; without callbacks it is
// dropped (no bridge exists then to have asked).
func (h *cgoHost) ApplySettings(t int32, reqID int64, settingsJSON []byte) {
	c := h.cbs.Load()
	if c == nil {
		return
	}
	cs := C.CString(string(settingsJSON))
	defer C.free(unsafe.Pointer(cs))
	C.lc_call_apply_settings(c.cb.apply_settings, c.ctx, C.int32_t(t), C.int64_t(reqID), cs)
}

// SecretGet reads one Keychain item through secret_get. The C copy of the
// value is zeroed before it is freed.
func (h *cgoHost) SecretGet(name string) ([]byte, bool, error) {
	c := h.cbs.Load()
	if c == nil {
		return nil, false, fmt.Errorf("secret_get %q: %w", name, errNoCallbacks)
	}
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	var found C.int32_t
	p := C.lc_call_secret_get(c.cb.secret_get, c.ctx, cn, &found)
	defer C.lc_wipe(p)
	switch {
	case found == 1 && p != nil:
		return C.GoBytes(unsafe.Pointer(p), C.int(C.strlen(p))), true, nil
	case found == 1:
		return nil, false, fmt.Errorf("secret_get %q: found, but the value is NULL", name)
	case found == 0:
		return nil, false, nil
	}
	return nil, false, fmt.Errorf("secret_get %q: failed with %d", name, found)
}

// SecretPut stores one Keychain item through secret_put unless it exists.
// The C copy of the value is zeroed before it is freed.
func (h *cgoHost) SecretPut(name string, value []byte) (exists bool, err error) {
	c := h.cbs.Load()
	if c == nil {
		return false, fmt.Errorf("secret_put %q: %w", name, errNoCallbacks)
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return false, fmt.Errorf("secret_put %q: the value holds a NUL byte, which a C string cannot carry", name)
	}
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	cv := secretArg(value)
	defer C.lc_wipe(cv)
	switch rc := C.lc_call_secret_put(c.cb.secret_put, c.ctx, cn, cv); rc {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("secret_put %q: failed with %d", name, rc)
	}
}

// secretArg is a malloc'd C copy of value (checked for NUL by the
// caller), which the caller wipes and frees with lc_wipe.
func secretArg(value []byte) *C.char {
	cv := (*C.char)(C.malloc(C.size_t(len(value) + 1)))
	buf := unsafe.Slice((*byte)(unsafe.Pointer(cv)), len(value)+1)
	buf[copy(buf, value)] = 0
	return cv
}

// SecretReplace creates or overwrites one Keychain item through
// secret_replace. The C copy of the value is zeroed before it is freed.
func (h *cgoHost) SecretReplace(name string, value []byte) error {
	c := h.cbs.Load()
	if c == nil {
		return fmt.Errorf("secret_replace %q: %w", name, errNoCallbacks)
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("secret_replace %q: the value holds a NUL byte, which a C string cannot carry", name)
	}
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	cv := secretArg(value)
	defer C.lc_wipe(cv)
	if rc := C.lc_call_secret_replace(c.cb.secret_replace, c.ctx, cn, cv); rc != 0 {
		return fmt.Errorf("secret_replace %q: failed with %d", name, rc)
	}
	return nil
}

// SecretDelete deletes one Keychain item through secret_delete (a missing
// one is no error).
func (h *cgoHost) SecretDelete(name string) error {
	c := h.cbs.Load()
	if c == nil {
		return fmt.Errorf("secret_delete %q: %w", name, errNoCallbacks)
	}
	cn := C.CString(name)
	defer C.free(unsafe.Pointer(cn))
	if rc := C.lc_call_secret_delete(c.cb.secret_delete, c.ctx, cn); rc != 0 {
		return fmt.Errorf("secret_delete %q: failed with %d", name, rc)
	}
	return nil
}
