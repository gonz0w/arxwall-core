/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include "pending.h"
#include <stddef.h>
#include <string.h>

int arx_guardian_boot_pending(struct arx_guardian_pending *owner,
    struct arx_guardian_recovery_intent *intent)
{
	if (intent != NULL) memset(intent, 0, sizeof(*intent));
	/* No positive issuer exists. Fixed installed entry cannot reach store reads
	 * or turn structural recovery intent into forwarding/PF/reset authority. */
	if (arx_guardian_boot_admission()) return -1;
	return arx_guardian_pending_read(owner, intent);
}
