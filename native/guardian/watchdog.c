/* SPDX-License-Identifier: BSD-3-Clause */
#include "watchdog.h"
#include "platform.h"
#include <stddef.h>

#define ADMISSION_NS UINT64_C(120000000000)

static int uncertain(struct arx_guardian_watchdog *owner)
{
	owner->phase = ARX_GUARDIAN_UNSAFE;
	return -1;
}

static int clock_read(struct arx_guardian_watchdog *owner, uint64_t *now)
{
	if (arx_guardian_clock(now) || *now < owner->last_clock)
		return uncertain(owner);
	owner->last_clock = *now;
	return 0;
}

static int feed(struct arx_guardian_watchdog *owner)
{
	int period, automatic;
	if (arx_guardian_period_read(&period) || period != owner->period ||
	    arx_guardian_auto_read(&automatic) || automatic != 0 ||
	    arx_guardian_period_write(owner->period) ||
	    arx_guardian_period_read(&period) || period != owner->period ||
	    arx_guardian_auto_read(&automatic) || automatic != 0)
		return uncertain(owner);
	return 0;
}

int arx_guardian_watchdog_arm(struct arx_guardian_watchdog *owner,
    int requested_period, int maximum_period)
{
	int period, automatic;
	uint64_t now;
	if (owner == NULL || owner->phase != ARX_GUARDIAN_NEW ||
	    owner->period || owner->progress || owner->last_clock ||
	    owner->admission_deadline || requested_period <= 0 ||
	    maximum_period <= 0 || requested_period > maximum_period)
		return -1;
	/* Even failed discovery retains this attempted ownership. No retry, restore
	 * or disable can turn an unknown hardware outcome into a fresh object. */
	owner->phase = ARX_GUARDIAN_UNSAFE;
	if (clock_read(owner, &now) || now > UINT64_MAX - ADMISSION_NS ||
	    arx_guardian_period_read(&period) || period != 0 ||
	    arx_guardian_auto_read(&automatic) ||
	    (automatic != 0 && automatic != 1))
		return -1;
	if (arx_guardian_auto_write(0) ||
	    arx_guardian_period_write(requested_period) ||
	    arx_guardian_period_read(&period) || period <= 0 ||
	    period > maximum_period || arx_guardian_auto_read(&automatic) ||
	    automatic != 0)
		return -1;
	/* IPMI can configure a timer without starting it. Write its effective
	 * period again to send the first tickle before allowing any PF load. */
	owner->period = period;
	if (feed(owner) || clock_read(owner, &now) ||
	    now > UINT64_MAX - ADMISSION_NS)
		return -1;
	owner->admission_deadline = now + ADMISSION_NS;
	owner->phase = ARX_GUARDIAN_ARMED;
	return 0;
}

static int before_deadline(struct arx_guardian_watchdog *owner)
{
	uint64_t now;
	if (clock_read(owner, &now))
		return -1;
	if (now >= owner->admission_deadline) {
		owner->phase = ARX_GUARDIAN_RECOVERING;
		return -1;
	}
	return 0;
}

int arx_guardian_watchdog_heartbeat(struct arx_guardian_watchdog *owner)
{
	if (owner == NULL || owner->phase != ARX_GUARDIAN_ARMED)
		return -1;
	if (before_deadline(owner) || feed(owner) || before_deadline(owner))
		return -1;
	return 0;
}

int arx_guardian_watchdog_admit(struct arx_guardian_watchdog *owner)
{
	if (owner == NULL || owner->phase != ARX_GUARDIAN_ARMED)
		return -1;
	/* Recheck after the hardware call: its completion may cross the deadline.
	 * There is one decision owner, not a concurrent timer/rollback writer. */
	if (before_deadline(owner) || feed(owner) || before_deadline(owner))
		return -1;
	owner->phase = ARX_GUARDIAN_COMMITTING;
	return 0;
}

int arx_guardian_watchdog_expire(struct arx_guardian_watchdog *owner)
{
	uint64_t now;
	if (owner == NULL)
		return -1;
	if (owner->phase == ARX_GUARDIAN_COMMITTING || owner->phase == ARX_GUARDIAN_RECOVERY_SETTLING)
		return 0; /* Never race rollback against an admitted publication. */
	if (owner->phase != ARX_GUARDIAN_ARMED || clock_read(owner, &now))
		return -1;
	if (now < owner->admission_deadline)
		return 0;
	owner->phase = ARX_GUARDIAN_RECOVERING;
	return 1;
}

int arx_guardian_watchdog_progress(struct arx_guardian_watchdog *owner,
    enum arx_guardian_commit_progress progress)
{
	uint64_t now;
	if (owner == NULL || (owner->phase != ARX_GUARDIAN_COMMITTING &&
	    owner->phase != ARX_GUARDIAN_RECOVERY_SETTLING))
		return -1;
	if (progress < ARX_GUARDIAN_FILE_SYNCED ||
	    progress > ARX_GUARDIAN_INSTALLATION_VERIFIED ||
	    (unsigned)progress != owner->progress + 1)
		return uncertain(owner);
	/* Only known completed synchronous progress can feed after admission. This
	 * imposes no new overall settlement deadline and accepts no idle keepalive.
	 * Blocking/uncertain native work has no independent feeding actor. */
	if (clock_read(owner, &now) || feed(owner) || clock_read(owner, &now))
		return -1;
	owner->progress = (unsigned)progress;
	return 0;
}

void arx_guardian_watchdog_uncertain(struct arx_guardian_watchdog *owner)
{
	if (owner != NULL)
		owner->phase = ARX_GUARDIAN_UNSAFE;
}

static int hardware_current(struct arx_guardian_watchdog *owner)
{
	int period, automatic;
	uint64_t now;
	if (clock_read(owner, &now) || owner->period <= 0 ||
	    arx_guardian_period_read(&period) || period != owner->period ||
	    arx_guardian_auto_read(&automatic) || automatic != 0) return uncertain(owner);
	return 0;
}
int arx_guardian_watchdog_current(struct arx_guardian_watchdog *owner)
{
	if (owner == NULL || owner->phase != ARX_GUARDIAN_ARMED) return -1;
	return before_deadline(owner) || hardware_current(owner) || before_deadline(owner) ? -1 : 0;
}
int arx_guardian_watchdog_recover(struct arx_guardian_watchdog *owner)
{
	if (owner == NULL || (owner->phase != ARX_GUARDIAN_ARMED && owner->phase != ARX_GUARDIAN_RECOVERING) ||
	    owner->progress || hardware_current(owner)) return -1;
	owner->phase = ARX_GUARDIAN_RECOVERING;
	return 0;
}
int arx_guardian_watchdog_recovery_settle(struct arx_guardian_watchdog *owner)
{
	if (owner == NULL || owner->phase != ARX_GUARDIAN_RECOVERING || owner->progress || hardware_current(owner)) return -1;
	owner->phase = ARX_GUARDIAN_RECOVERY_SETTLING;
	return 0;
}
int arx_guardian_watchdog_release(struct arx_guardian_watchdog *owner)
{
	int period, automatic;
	if (owner == NULL || (owner->phase != ARX_GUARDIAN_COMMITTING &&
	    owner->phase != ARX_GUARDIAN_RECOVERY_SETTLING) || owner->progress != ARX_GUARDIAN_INSTALLATION_VERIFIED)
		return -1;
	if (hardware_current(owner) || arx_guardian_period_write(0) ||
	    arx_guardian_period_read(&period) || period != 0 ||
	    arx_guardian_auto_read(&automatic) || automatic != 0) return uncertain(owner);
	owner->phase = ARX_GUARDIAN_RELEASED;
	return 0;
}
