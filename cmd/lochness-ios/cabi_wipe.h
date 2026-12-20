/* cabi_wipe.h: internal to the cgo shim (cabi.go, and cabitest.go's
 * tests); not one of the framework's headers (scripts/ios/build.sh). */
#ifndef LOCHNESS_CABI_WIPE_H
#define LOCHNESS_CABI_WIPE_H

#include <stdlib.h>
#include <string.h>

/* lc_zero zeroes the strlen(p) bytes of p through a volatile pointer, so
 * the compiler cannot drop the stores as dead before a free (a plain
 * memset before free may be elided at -O2). */
static inline void lc_zero(char *p) {
	size_t n = strlen(p);
	volatile unsigned char *v = (volatile unsigned char *)p;
	for (size_t i = 0; i < n; i++) {
		v[i] = 0;
	}
}

/* lc_wipe zeroes and frees a malloc'd string that may hold a secret. */
static inline void lc_wipe(char *p) {
	if (p != NULL) {
		lc_zero(p);
		free(p);
	}
}

#endif
