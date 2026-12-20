//go:build cgo && lochnesscabi

package main

// Test support for cabi_test.go (test files cannot use cgo): fake C
// callbacks that record into C buffers, and Go-typed wrappers of the
// exports. The lochnesscabi tag keeps it out of the shipped archive.

/*
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lochness_types.h"
#include "cabi_wipe.h"

// fake_buf is n bytes of c, then a NUL when terminated (else none).
static char *fake_buf(size_t n, char c, int terminated) {
	char *p = malloc(n + (terminated ? 1 : 0));
	memset(p, c, n);
	if (terminated) {
		p[n] = 0;
	}
	return p;
}

static pthread_mutex_t fake_mu = PTHREAD_MUTEX_INITIALIZER;
static char fake_logs[1 << 16];
static size_t fake_logs_len;
static void *fake_ctx;
static int32_t fake_apply_h;
static int64_t fake_apply_req;
static char fake_apply_json[256];
static int fake_get_mode; // 0 none, 1 found, 2 found NULL, 3 error, 4 none with a buffer
static char fake_put[512];
static int32_t fake_put_rc;
static char fake_replace[512];
static int32_t fake_replace_rc;
static char fake_delete[300];
static int32_t fake_delete_rc;

static void fake_log(void *ctx, int32_t level, const char *msg) {
	pthread_mutex_lock(&fake_mu);
	fake_ctx = ctx;
	size_t room = sizeof fake_logs - fake_logs_len;
	int n = snprintf(fake_logs + fake_logs_len, room, "%d %s\n", level, msg);
	if (n > 0) {
		fake_logs_len += (size_t)n < room ? (size_t)n : room - 1;
	}
	pthread_mutex_unlock(&fake_mu);
}

static void fake_apply(void *ctx, int32_t h, int64_t req_id, const char *js) {
	pthread_mutex_lock(&fake_mu);
	fake_ctx = ctx;
	fake_apply_h = h;
	fake_apply_req = req_id;
	snprintf(fake_apply_json, sizeof fake_apply_json, "%s", js);
	pthread_mutex_unlock(&fake_mu);
}

static char *fake_get(void *ctx, const char *name, int32_t *found) {
	char buf[300];
	snprintf(buf, sizeof buf, "value-of-%s", name);
	switch (fake_get_mode) {
	case 1: *found = 1; return strdup(buf);
	case 2: *found = 1; return NULL;
	case 3: *found = -7; return NULL;
	case 4: *found = 0; return strdup(buf);
	}
	*found = 0;
	return NULL;
}

static int32_t fake_put_fn(void *ctx, const char *name, const char *value) {
	snprintf(fake_put, sizeof fake_put, "%s=%s", name, value);
	return fake_put_rc;
}

static int32_t fake_replace_fn(void *ctx, const char *name, const char *value) {
	snprintf(fake_replace, sizeof fake_replace, "%s=%s", name, value);
	return fake_replace_rc;
}

static int32_t fake_delete_fn(void *ctx, const char *name) {
	snprintf(fake_delete, sizeof fake_delete, "%s", name);
	return fake_delete_rc;
}

// fake_callbacks fills cb, with member null (0..5) left NULL; -1 = none.
static void fake_callbacks(lc_callbacks *cb, int null) {
	cb->log = null == 0 ? NULL : fake_log;
	cb->apply_settings = null == 1 ? NULL : fake_apply;
	cb->secret_get = null == 2 ? NULL : fake_get;
	cb->secret_put = null == 3 ? NULL : fake_put_fn;
	cb->secret_replace = null == 4 ? NULL : fake_replace_fn;
	cb->secret_delete = null == 5 ? NULL : fake_delete_fn;
}

static char *fake_take_logs(void) {
	pthread_mutex_lock(&fake_mu);
	char *s = strndup(fake_logs, fake_logs_len);
	fake_logs_len = 0;
	pthread_mutex_unlock(&fake_mu);
	return s;
}

static void fake_set(int get_mode, int32_t put_rc) {
	fake_get_mode = get_mode;
	fake_put_rc = put_rc;
	fake_put[0] = 0;
}

static void fake_set_rd(int32_t replace_rc, int32_t delete_rc) {
	fake_replace_rc = replace_rc;
	fake_delete_rc = delete_rc;
	fake_replace[0] = 0;
	fake_delete[0] = 0;
}

static char *fake_last_replace(void) { return strdup(fake_replace); }
static char *fake_last_delete(void) { return strdup(fake_delete); }
static int32_t fake_abi_version(void) { return LC_ABI_VERSION; }

// Go cannot reference static C variables, only call static functions.
static int fake_ctx_target;
static void *fake_ctx_want(void) { return &fake_ctx_target; }

static uintptr_t fake_ctx_seen(void) {
	pthread_mutex_lock(&fake_mu);
	uintptr_t c = (uintptr_t)fake_ctx;
	pthread_mutex_unlock(&fake_mu);
	return c;
}

static char *fake_last_apply(int32_t *h, int64_t *req) {
	pthread_mutex_lock(&fake_mu);
	*h = fake_apply_h;
	*req = fake_apply_req;
	char *s = strdup(fake_apply_json);
	pthread_mutex_unlock(&fake_mu);
	return s;
}

static char *fake_last_put(void) { return strdup(fake_put); }

static const int fake_codes[] = {LC_EINVAL, LC_ENOHANDLE, LC_ESTATE, LC_ENOCALLBACKS, LC_EINTERNAL, LC_LOG_DEBUG, LC_LOG_INFO, LC_LOG_ERROR};
static int fake_ncodes(void) { return sizeof fake_codes / sizeof fake_codes[0]; }
static int fake_code(int i) { return fake_codes[i]; }
*/
import "C"

import "unsafe"

// fakeCtx is the ctx the fake callbacks are registered with.
func fakeCtx() uintptr { return uintptr(C.fake_ctx_want()) }

// shippedNewBridge is cabi.go's newBridge, which tests replace.
var shippedNewBridge = newBridge

// resetCABI forgets the callbacks and the bridge, as in a new process.
func resetCABI() {
	host.cbs.Store(nil)
	bridgeMu.Lock()
	bridge = nil
	bridgeMu.Unlock()
	newBridge = shippedNewBridge
	C.free(unsafe.Pointer(C.fake_take_logs()))
	C.fake_set(0, 0)
	C.fake_set_rd(0, 0)
}

// setFakeCallbacks registers the fakes with member null (0 log,
// 1 apply_settings, 2 secret_get, 3 secret_put, 4 secret_replace,
// 5 secret_delete) NULL, -1 for none, or
// passes a NULL struct for -2.
func setFakeCallbacks(null int) int32 {
	if null == -2 {
		return int32(lc_set_callbacks(nil, nil))
	}
	cb := (*C.lc_callbacks)(C.malloc(C.sizeof_lc_callbacks))
	defer C.free(unsafe.Pointer(cb))
	C.fake_callbacks(cb, C.int(null))
	return int32(lc_set_callbacks(cb, C.fake_ctx_want()))
}

// takeLogs returns and clears the fake log ("<level> <msg>\n" lines).
func takeLogs() string {
	p := C.fake_take_logs()
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

// fakeCtxSeen is the ctx the last log or apply_settings call got.
func fakeCtxSeen() uintptr { return uintptr(C.fake_ctx_seen()) }

// lastApply is the last apply_settings call.
func lastApply() (int32, int64, string) {
	var h C.int32_t
	var req C.int64_t
	p := C.fake_last_apply(&h, &req)
	defer C.free(unsafe.Pointer(p))
	return int32(h), int64(req), C.GoString(p)
}

// setSecretFakes picks secret_get's answer (0 none, 1 found, 2 found
// NULL, 3 error, 4 none with a buffer) and secret_put's return code.
func setSecretFakes(getMode int, putRC int32) { C.fake_set(C.int(getMode), C.int32_t(putRC)) }

// lastPut is "<name>=<value>" of the last secret_put call.
func lastPut() string {
	p := C.fake_last_put()
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

// setReplaceDelete picks secret_replace's and secret_delete's return
// codes and clears their records.
func setReplaceDelete(replaceRC, deleteRC int32) {
	C.fake_set_rd(C.int32_t(replaceRC), C.int32_t(deleteRC))
}

// lastReplace is "<name>=<value>" of the last secret_replace call.
func lastReplace() string {
	p := C.fake_last_replace()
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

// lastDelete is the name of the last secret_delete call.
func lastDelete() string {
	p := C.fake_last_delete()
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p)
}

// headerABIVersion is LC_ABI_VERSION as lochness_types.h defines it.
func headerABIVersion() int32 { return int32(C.fake_abi_version()) }

// abiVersion is lc_abi_version().
func abiVersion() int32 { return int32(lc_abi_version()) }

// cCodes are the header's LC_E* codes, then LC_LOG_DEBUG, INFO, ERROR.
func cCodes() []int32 {
	out := make([]int32, C.fake_ncodes())
	for i := range out {
		out[i] = int32(C.fake_code(C.int(i)))
	}
	return out
}

// cstr runs f with s as a C string, or NULL when s is nil.
func cstr[T any](s *string, f func(*C.char) T) T {
	if s == nil {
		return f(nil)
	}
	cs := C.CString(*s)
	defer C.free(unsafe.Pointer(cs))
	return f(cs)
}

func start(cfg *string) int32 {
	return cstr(cfg, func(p *C.char) int32 { return int32(lc_start(p)) })
}

func settingsDone(h int32, req int64, fd int32, errText *string) int32 {
	return cstr(errText, func(p *C.char) int32 {
		return int32(lc_settings_done(C.int32_t(h), C.int64_t(req), C.int32_t(fd), p))
	})
}

func linkChanged(h int32, js *string) int32 {
	return cstr(js, func(p *C.char) int32 { return int32(lc_link_changed(C.int32_t(h), p)) })
}

func sleep(h int32) int32 { return int32(lc_sleep(C.int32_t(h))) }
func wake(h int32) int32  { return int32(lc_wake(C.int32_t(h))) }
func emitEvent(h int32, js *string) int32 {
	return cstr(js, func(p *C.char) int32 { return int32(lc_emit_event(C.int32_t(h), p)) })
}
func updatePrefs(h int32, js *string) int32 {
	return cstr(js, func(p *C.char) int32 { return int32(lc_update_prefs(C.int32_t(h), p)) })
}
func stop(h int32) int32 { return int32(lc_stop(C.int32_t(h))) }

// status returns lc_status's JSON, and false for NULL.
func status(h int32) (string, bool) {
	p := lc_status(C.int32_t(h))
	if p == nil {
		return "", false
	}
	defer lc_free(p)
	return C.GoString(p), true
}

// resolve returns lc_resolve's JSON for name (nil = NULL), and false
// for NULL.
func resolve(h int32, name *string) (string, bool) {
	var out *C.char
	if name == nil {
		out = lc_resolve(C.int32_t(h), nil)
	} else {
		cs := C.CString(*name)
		defer C.free(unsafe.Pointer(cs))
		out = lc_resolve(C.int32_t(h), cs)
	}
	if out == nil {
		return "", false
	}
	defer lc_free(out)
	return C.GoString(out), true
}

// resolveBuf calls lc_resolve with a C buffer of n 'x' bytes (no NUL
// when terminated is false).
func resolveBuf(h int32, n int, terminated bool) bool {
	ok := false
	withBuf(n, terminated, func(p *C.char) int32 {
		out := lc_resolve(C.int32_t(h), p)
		ok = out != nil
		lc_free(out)
		return 0
	})
	return ok
}

// ping returns lc_ping's JSON for target (nil = NULL), and false for
// NULL.
func ping(h int32, target *string, timeoutMS int64) (string, bool) {
	var out *C.char
	if target == nil {
		out = lc_ping(C.int32_t(h), nil, C.int64_t(timeoutMS))
	} else {
		cs := C.CString(*target)
		defer C.free(unsafe.Pointer(cs))
		out = lc_ping(C.int32_t(h), cs, C.int64_t(timeoutMS))
	}
	if out == nil {
		return "", false
	}
	defer lc_free(out)
	return C.GoString(out), true
}

// pingBuf calls lc_ping with a target C buffer of n 'x' bytes (no NUL
// when terminated is false).
func pingBuf(h int32, n int, terminated bool) bool {
	ok := false
	withBuf(n, terminated, func(p *C.char) int32 {
		out := lc_ping(C.int32_t(h), p, 0)
		ok = out != nil
		lc_free(out)
		return 0
	})
	return ok
}

// version returns lc_version's string, freed with lc_free.
func version() string {
	p := lc_version()
	defer lc_free(p)
	return C.GoString(p)
}

func freeNil() { lc_free(nil) }

// withBuf runs f with a malloc'd C buffer of n 'x' bytes, NUL-terminated
// or not (then strnlen is the only safe read).
func withBuf(n int, terminated bool, f func(*C.char) int32) int32 {
	t := C.int(0)
	if terminated {
		t = 1
	}
	p := C.fake_buf(C.size_t(n), 'x', t)
	defer C.free(unsafe.Pointer(p))
	return f(p)
}

// startBuf is lc_start on withBuf(n, terminated).
func startBuf(n int, terminated bool) int32 {
	return withBuf(n, terminated, func(p *C.char) int32 { return int32(lc_start(p)) })
}

// linkChangedBuf is lc_link_changed on withBuf(n, terminated).
func linkChangedBuf(h int32, n int, terminated bool) int32 {
	return withBuf(n, terminated, func(p *C.char) int32 { return int32(lc_link_changed(C.int32_t(h), p)) })
}

// emitEventBuf is lc_emit_event on withBuf(n, terminated).
func emitEventBuf(h int32, n int, terminated bool) int32 {
	return withBuf(n, terminated, func(p *C.char) int32 { return int32(lc_emit_event(C.int32_t(h), p)) })
}

// updatePrefsBuf is lc_update_prefs on withBuf(n, terminated).
func updatePrefsBuf(h int32, n int, terminated bool) int32 {
	return withBuf(n, terminated, func(p *C.char) int32 { return int32(lc_update_prefs(C.int32_t(h), p)) })
}

// settingsDoneBuf is lc_settings_done with err withBuf(n, terminated).
func settingsDoneBuf(h int32, n int, terminated bool) int32 {
	return withBuf(n, terminated, func(p *C.char) int32 {
		return int32(lc_settings_done(C.int32_t(h), 1, -1, p))
	})
}

// zeroed runs lc_zero on a C copy of b and returns the copy afterwards.
func zeroed(b []byte) []byte {
	p := C.CBytes(b)
	defer C.free(p)
	C.lc_zero((*C.char)(p))
	return C.GoBytes(p, C.int(len(b)))
}
