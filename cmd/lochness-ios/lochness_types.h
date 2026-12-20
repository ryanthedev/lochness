/* lochness_types.h: the types and codes of the lochness C ABI (LochnessKit).
 * The cgo preamble of cabi.go includes only this header; lochness.h adds
 * the function declarations. */
#ifndef LOCHNESS_TYPES_H
#define LOCHNESS_TYPES_H

#include <stdint.h>

/* The ABI version this header describes; lc_abi_version() returns the one
 * the framework was built with, and a host refuses a mismatch before
 * lc_set_callbacks. 1: plan 4. 2: lc_callbacks gains secret_replace and
 * secret_delete (node key rotation, plan 3 phase 1). */
#define LC_ABI_VERSION 2

/* Error codes: lc_* calls return 0 (or a handle > 0) on success. */
#define LC_EINVAL       (-1) /* bad argument or config */
#define LC_ENOHANDLE    (-2) /* unknown or stopped handle */
#define LC_ESTATE       (-3) /* call not valid in this state */
#define LC_ENOCALLBACKS (-4) /* lc_set_callbacks has not succeeded */
#define LC_EINTERNAL    (-5) /* internal error or recovered panic (logged) */

/* Levels of lc_callbacks.log. */
#define LC_LOG_DEBUG 0
#define LC_LOG_INFO  1
#define LC_LOG_ERROR 2

/* The callbacks Go calls, from any thread. Strings passed in are valid only
 * during the call. None may block on a queue the caller of an lc_* function
 * is waiting on. */
typedef void (*lc_log_fn)(void *ctx, int32_t level, const char *msg);
/* Must return at once; answered later by exactly one lc_settings_done. */
typedef void (*lc_apply_settings_fn)(void *ctx, int32_t h, int64_t req_id, const char *settings_json);
/* Returns a malloc'd NUL-terminated value (Go frees it) and sets *found to
 * 1, or returns NULL and sets *found to 0 (no such item) or < 0 (error). */
typedef char *(*lc_secret_get_fn)(void *ctx, const char *name, int32_t *found);
/* Stores value under name unless it exists: 0 stored, 1 exists, < 0 error. */
typedef int32_t (*lc_secret_put_fn)(void *ctx, const char *name, const char *value);
/* Creates or overwrites the item: 0 stored, < 0 error. */
typedef int32_t (*lc_secret_replace_fn)(void *ctx, const char *name, const char *value);
/* Deletes the item: 0 deleted or no such item, < 0 error. */
typedef int32_t (*lc_secret_delete_fn)(void *ctx, const char *name);

typedef struct lc_callbacks {
	lc_log_fn log;
	lc_apply_settings_fn apply_settings;
	lc_secret_get_fn secret_get;
	lc_secret_put_fn secret_put;
	lc_secret_replace_fn secret_replace; /* LC_ABI_VERSION 2 */
	lc_secret_delete_fn secret_delete;   /* LC_ABI_VERSION 2 */
} lc_callbacks;

#endif /* LOCHNESS_TYPES_H */
