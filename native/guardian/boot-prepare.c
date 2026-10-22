/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include "store-open.h"
#include <stddef.h>
#include <string.h>

int arx_guardian_boot_prepare(struct arx_guardian_boot_owner *owner,
    struct arx_guardian_recovery_intent *intent)
{
	struct arx_guardian_recovery_intent selected;
	int read_result, close_result, i;
	if (intent != NULL) memset(intent, 0, sizeof(*intent));
	/* Fixed installed gate has no positive issuer; no path operation precedes it. */
	if (arx_guardian_boot_admission() || owner == NULL || intent == NULL ||
	    owner->phase != ARX_GUARDIAN_BOOT_NEW || owner->directory.phase != ARX_GUARDIAN_STORE_NEW ||
	    owner->pending.phase != ARX_GUARDIAN_PENDING_NEW || owner->pending.store != -1 ||
	    owner->pending.unresolved_file != -1) return -1;
	for (i = 0; i < 4; i++) if (owner->directory.descriptors[i] != -1) return -1;
	owner->phase = ARX_GUARDIAN_BOOT_UNSAFE;
	if (arx_guardian_store_acquire(&owner->directory)) return -1;
	owner->pending.store = owner->directory.descriptors[3];
	read_result = arx_guardian_pending_read(&owner->pending, &selected);
	close_result = arx_guardian_store_release(&owner->directory);
	if (!close_result) owner->pending.store = -1;
	if (read_result || close_result) return -1;
	*intent = selected;
	owner->phase = ARX_GUARDIAN_BOOT_PREPARED;
	return 0;
}
