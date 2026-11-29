/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_STORE_OPEN_H
#define ARX_GUARDIAN_STORE_OPEN_H
#include "pending.h"

enum arx_guardian_store_phase { ARX_GUARDIAN_STORE_NEW = 0,
	ARX_GUARDIAN_STORE_UNSAFE, ARX_GUARDIAN_STORE_OPEN, ARX_GUARDIAN_STORE_CLOSED };
struct arx_guardian_store_owner {
	/* Initialize all four to -1. Never erase an uncertain close or reuse owner. */
	int descriptors[4];
	enum arx_guardian_store_phase phase;
};
int arx_guardian_store_acquire(struct arx_guardian_store_owner *);
struct arx_guardian_watchdog;
/* Same opener, invalidating an admitted owner before internal failure cleanup. */
int arx_guardian_store_acquire_admitted(struct arx_guardian_store_owner *,
    struct arx_guardian_watchdog *);
int arx_guardian_store_release(struct arx_guardian_store_owner *);

enum arx_guardian_boot_phase { ARX_GUARDIAN_BOOT_NEW = 0,
	ARX_GUARDIAN_BOOT_UNSAFE, ARX_GUARDIAN_BOOT_PREPARED };
struct arx_guardian_boot_owner {
	struct arx_guardian_store_owner directory;
	struct arx_guardian_pending pending;
	enum arx_guardian_boot_phase phase;
};
/* Private installed composition: no client-supplied path, FD or qualification. */
int arx_guardian_boot_prepare(struct arx_guardian_boot_owner *,
    struct arx_guardian_recovery_intent *);
/* Protected enrollment data only, never caller, current-map or history proof.
 * Existing ARXAV01 is fixed104 bytes; only the enrolled variant reads it. */
#define ARX_GUARDIAN_ADMINISTRATOR_BYTES 104
int arx_guardian_boot_prepare_enrolled(struct arx_guardian_boot_owner *,
    struct arx_guardian_recovery_intent *, unsigned char *);
#endif
