/* lochness.h: the lochness C ABI (LochnessKit), the Go node behind an iOS
 * Packet Tunnel Provider. All strings are UTF-8; JSON payloads carry
 * "v":1. Returned char * are freed by the caller with lc_free. Every call
 * may come from any thread. Errors are also logged through
 * lc_callbacks.log. Not included by the cgo preamble: its const
 * prototypes would conflict with cgo's own in _cgo_export.c. */
#ifndef LOCHNESS_H
#define LOCHNESS_H

#include "lochness_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Registers the callbacks (copied) and their ctx; once per process, before
 * lc_start. A second call replaces the set. NULL cb or member: LC_EINVAL. */
extern int32_t lc_set_callbacks(const lc_callbacks *cb, void *ctx);

/* Starts a tunnel from a config JSON (at most 1 MiB; NULL or longer is
 * LC_EINVAL, read no further than 1 MiB + 1 bytes); does not block on the
 * network. Returns a handle > 0, or an LC_E* code: LC_ESTATE while another
 * tunnel is live (one at a time, until its lc_stop has returned). */
extern int32_t lc_start(const char *config_json);

/* Answers one apply_settings request, exactly once. err NULL = applied;
 * "unconfirmed" with tun_fd >= 0 = the wait ran out but the utun was found;
 * any other err = failed. tun_fd is -1 when not found. An err over 4 KiB
 * is cut to 4 KiB and marked " [truncated]". */
extern int32_t lc_settings_done(int32_t h, int64_t req_id, int32_t tun_fd, const char *err);

/* An NWPathMonitor update (path JSON, at most 1 MiB; NULL or longer is
 * LC_EINVAL). */
extern int32_t lc_link_changed(int32_t h, const char *path_json);

/* The provider's sleep and wake. */
extern int32_t lc_sleep(int32_t h);
extern int32_t lc_wake(int32_t h);

/* Emits a Swift-originated telemetry event JSON (at most 1 MiB; NULL or
 * longer is LC_EINVAL). */
extern int32_t lc_emit_event(int32_t h, const char *event_json);

/* Updates live preferences (exit_node, accept_routes) on a running tunnel
 * without tearing it down (prefs JSON, at most 1 MiB; NULL or longer is
 * LC_EINVAL). */
extern int32_t lc_update_prefs(int32_t h, const char *prefs_json);

/* The tunnel's status JSON, or NULL (logged) for a bad handle. */
extern char *lc_status(int32_t h);

/* Answers a name from the tunnel's MagicDNS records (the app's "resolve
 * name" field): {"v":1,"name":...,"addrs":[...]} for a tailnet name (a
 * bare label is looked up under the suffix), else {"v":1,"error":...}.
 * NULL (logged) for a bad handle, or a NULL, empty or over-253-byte name. */
extern char *lc_resolve(int32_t h, const char *name);

/* Pings one peer (its name, MagicDNS name or overlay address; at most 253
 * bytes, read no further than 254) with a disco ping and waits up to
 * timeout_ms for the pong (0 = 5 s, at most 60 s; lc_stop ends the wait):
 * call it off any queue that must not block. Returns
 * {"v":1,"peer_name":...,"peer_ip":...,"kind":"direct"|"derp","addr":...,
 * "region":...,"latency_ms":...} (localapi.PingResult), with "error" in
 * place of the path when no pong came or no peer matched. NULL (logged)
 * for a bad handle, a NULL, empty or over-long target, or a negative
 * timeout_ms. */
extern char *lc_ping(int32_t h, const char *target, int64_t timeout_ms);

/* Stops a tunnel; idempotent (0 again for a stopped handle). The handle is
 * invalid afterwards. */
extern int32_t lc_stop(int32_t h);

/* The version string: lochness, wireguard-go and tailscale.com versions. */
extern char *lc_version(void);

/* LC_ABI_VERSION as the framework was built; a host whose header differs
 * must not call lc_set_callbacks (its lc_callbacks has another layout). */
extern int32_t lc_abi_version(void);

/* Frees a string returned by lc_status, lc_resolve, lc_ping or lc_version; NULL is a no-op. */
extern void lc_free(char *p);

#ifdef __cplusplus
}
#endif

#endif /* LOCHNESS_H */
