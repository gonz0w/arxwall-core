/* SPDX-License-Identifier: BSD-3-Clause */
#include "commit.h"
#include <stdio.h>

int main(void)
{
	/* No qualified caller/admitted owner factory exists. The actual installed
	 * composition refuses before dereferencing owners or invoking OS boundaries. */
	if (arx_guardian_installed_commit(NULL, NULL)) {
		fputs("Arxwall guardian unqualified; writable startup refused.\n", stderr);
		return 78;
	}
	return 78; /* No positive installed runner exists. */
}
