/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_WATCHDOG_H
#define ARX_GUARDIAN_WATCHDOG_H
#include <stdint.h>

enum arx_guardian_phase {
	ARX_GUARDIAN_NEW = 0,
	ARX_GUARDIAN_ARMED,
	ARX_GUARDIAN_COMMITTING,
	ARX_GUARDIAN_RECOVERING,
	ARX_GUARDIAN_UNSAFE,
	ARX_GUARDIAN_RECOVERY_SETTLING,
	ARX_GUARDIAN_RELEASED
};

/* Private integration points: these are completed synchronous operations, not
 * client assertions, generic keepalives, durable receipts or authority grants. */
enum arx_guardian_commit_progress {
	ARX_GUARDIAN_FILE_SYNCED = 1,
	ARX_GUARDIAN_NAMESPACE_PUBLISHED,
	ARX_GUARDIAN_DIRECTORY_SYNCED,
	ARX_GUARDIAN_INSTALLATION_VERIFIED
};

struct arx_guardian_watchdog {
	enum arx_guardian_phase phase;
	int period;
	unsigned progress;
	uint64_t last_clock;
	uint64_t admission_deadline;
};

/* Caller owns a zero-initialized object, proven exclusive lifetime, qualified
 * hardware/profile and durable preparation/old-reader retirement. None of these
 * functions admits a caller, establishes those proofs, performs PF operations
 * or enables writable startup. Unknown/active hardware is never adopted. */
int arx_guardian_watchdog_arm(struct arx_guardian_watchdog *, int, int);
int arx_guardian_watchdog_heartbeat(struct arx_guardian_watchdog *);
/* Fresh path proof and explicit authentication must already be verified by the
 * qualified guardian. Timely admission is permission to settle, never success. */
int arx_guardian_watchdog_admit(struct arx_guardian_watchdog *);
/* 1 selects recovery, 0 means no expiry decision, -1 is refusal/uncertainty. */
int arx_guardian_watchdog_expire(struct arx_guardian_watchdog *);
int arx_guardian_watchdog_progress(struct arx_guardian_watchdog *,
    enum arx_guardian_commit_progress);
void arx_guardian_watchdog_uncertain(struct arx_guardian_watchdog *);
/* Private same-owner corroboration/transition only, never a hardware factory. */
int arx_guardian_watchdog_current(struct arx_guardian_watchdog *);
int arx_guardian_watchdog_recover(struct arx_guardian_watchdog *);
/* Only after actual previous installation/clear/map; no confirmation renewal. */
int arx_guardian_watchdog_recovery_settle(struct arx_guardian_watchdog *);
/* Only the actual terminal writer calls after durable+installed progress4.
 * Unknown disarm retains UNSAFE ownership; no restore/retry/automatic feeding. */
int arx_guardian_watchdog_release(struct arx_guardian_watchdog *);
#endif
