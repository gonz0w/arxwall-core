/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_COMMIT_H
#define ARX_GUARDIAN_COMMIT_H
#include "store-open.h"
#include "watchdog.h"
enum arx_guardian_commit_phase { ARX_GUARDIAN_COMMIT_NEW = 0,
	ARX_GUARDIAN_COMMIT_UNSAFE, ARX_GUARDIAN_STORAGE_SETTLED };
struct arx_guardian_commit_owner {
	struct arx_guardian_store_owner directory;
	struct arx_guardian_pending pending;
	/* Initialize -1. Retain an uncertain close; never retry the number. */
	int scratch;
	enum arx_guardian_commit_phase phase;
};
/* Private composition for the qualified, sole admitted guardian only. Stored
 * journal bytes cannot supply installed-PF, caller or fresh-path authority. */
int arx_guardian_commit_settle(struct arx_guardian_commit_owner *,
    struct arx_guardian_watchdog *);
/* Real installed entry remains behind the unchanged constant refusal gate. */
int arx_guardian_installed_commit(struct arx_guardian_commit_owner *,
    struct arx_guardian_watchdog *);
#endif
