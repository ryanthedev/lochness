/* smoke.c: links against the c-archive with only lochness.h and the
 * modulemap's link set (header_test.go, DW-2.4). */
#include <stdio.h>

#include "lochness.h"

int main(void) {
	char *v = lc_version();
	if (v == NULL) {
		return 1;
	}
	printf("version %s\n", v);
	lc_free(v);
	lc_free(NULL);
	printf("start %d\n", (int)lc_start("{}"));
	return 0;
}
