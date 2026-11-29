/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include "boot-owner.h"
#include "install.h"
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	struct arx_guardian_install_owner owner = {
		.boot = {{{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
		    {-1, -1, ARX_GUARDIAN_PENDING_NEW}, ARX_GUARDIAN_BOOT_NEW},
		.directory = {{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
		.authority = {-1, -1, ARX_GUARDIAN_PENDING_NEW},
		.fd = {-1, -1, -1, -1, -1, -1, -1, -1}, .phase = ARX_GUARDIAN_INSTALL_NEW
	};
	/* This explicit V2 source path loads protected previous/confirmed material,
	 * settles pending recovery, then records a fresh boot epoch. No V1 guessing,
	 * old timer reconstruction or physical-boot proof from bytes. The unchanged
	 * gates refuse before all OS work; no capture or forwarding is enabled. */
	if (arx_guardian_installed_admission() || arx_guardian_boot_admission() ||
	    arx_guardian_boot_owner_acquire() || arx_guardian_install_boot_v2(&owner)) {
		fputs("Arxwall policy boot gate unqualified; forwarding admission refused.\n", stderr);
	} else {
		/* A source map is meaningful only in this live owner. It is not an exit
		 * receipt or permission to expose a caller/enable forwarding. */
		(void)arx_guardian_install_release(&owner);
	}
	if (owner.phase == ARX_GUARDIAN_INSTALL_UNSAFE) {
		fputs("Arxwall boot ownership unresolved; recovery required.\n", stderr);
		/* Keep this SAME owner; never abandon an unreaped original or uncertain
		 * close/ticket by normal exit. No automatic repair/reset/restart exists. */
		for (;;) (void)pause();
	}
	return 78; /* No forwarding/caller admission or transferable installed proof. */
}
