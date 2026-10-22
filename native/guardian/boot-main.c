/* SPDX-License-Identifier: BSD-3-Clause */
#include "store-open.h"
#include <stdio.h>

int main(void)
{
	struct arx_guardian_boot_owner owner = {
		{{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
		{-1, -1, ARX_GUARDIAN_PENDING_NEW}, ARX_GUARDIAN_BOOT_NEW
	};
	struct arx_guardian_recovery_intent intent;
	/* The fixed opener is connected, but no qualified installed factory exists. */
	if (arx_guardian_boot_prepare(&owner, &intent)) {
		fputs("Arxwall policy boot gate unqualified; forwarding admission refused.\n", stderr);
		return 78;
	}
	return 78; /* Never changes forwarding, PF, boot records or watchdogs. */
}
