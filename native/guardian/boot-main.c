/* SPDX-License-Identifier: BSD-3-Clause */
#include "pending.h"
#include <stdio.h>

int main(void)
{
	/* No qualified store factory exists. The real pending-recovery composition
	 * refuses at installed admission before dereferencing a store capability. */
	if (arx_guardian_boot_pending(NULL, NULL)) {
		fputs("Arxwall policy boot gate unqualified; forwarding admission refused.\n", stderr);
		return 78;
	}
	return 78; /* Never changes forwarding, PF, boot records or watchdogs. */
}
