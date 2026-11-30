/* SPDX-License-Identifier: BSD-3-Clause */
/* Source expectations authored before the8.0 guard edit, NOT RUN. Include the
 * actual adapter with every OS leaf intercepted; no native/driver proof. */
/* Prospective admitted-target build: this file plus watchdog.c, with
 * -I native/guardian/tests/platform-test-include. Sysctl fixture selectors are
 * not native ABI evidence. There is no integrated native fixture runner. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD8 amd64 test executor required; no host validation permission
#endif
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../watchdog.h"

static struct {
	int period, automatic, sysctls, identities, names, clocks;
	int nonroot, uname_fail, sysctl_fail, short_read, clock_fail, no_driver, clamp;
	const char *release, *system, *machine;
	uint64_t now;
} fake;

#define CHECK(test) do { if (!(test)) { \
	fprintf(stderr, "guardian actual adapter interception failed at line %d\n", __LINE__); \
	exit(1); } } while (0)

static uid_t arxp_getuid(void) { fake.identities++; return fake.nonroot == 1 ? 1000 : 0; }
static uid_t arxp_geteuid(void) { fake.identities++; return fake.nonroot == 2 ? 1000 : 0; }
static gid_t arxp_getgid(void) { fake.identities++; return fake.nonroot == 3 ? 1000 : 0; }
static gid_t arxp_getegid(void) { fake.identities++; return fake.nonroot == 4 ? 1000 : 0; }
static int arxp_uname(struct utsname *host)
{
	fake.names++;
	if (fake.uname_fail) return -1;
	memset(host, 0, sizeof(*host));
	memcpy(host->sysname, fake.system, strlen(fake.system) + 1);
	memcpy(host->release, fake.release, strlen(fake.release) + 1);
	memcpy(host->machine, fake.machine, strlen(fake.machine) + 1);
	return 0;
}
static int arxp_clock_gettime(clockid_t which, struct timespec *now)
{
	CHECK(which == CLOCK_MONOTONIC && now != NULL);
	fake.clocks++;
	if (fake.clock_fail) return -1;
	now->tv_sec = (time_t)(fake.now / UINT64_C(1000000000));
	now->tv_nsec = (long)(fake.now % UINT64_C(1000000000));
	return 0;
}

/* The shim supplies only intercepted sysctl declarations/selectors. */
#define ARX_GUARDIAN_PLATFORM_TEST 1
#define getuid arxp_getuid
#define geteuid arxp_geteuid
#define getgid arxp_getgid
#define getegid arxp_getegid
#define uname arxp_uname
#define clock_gettime arxp_clock_gettime
#define sysctl arxp_sysctl
#include "../platform.c"

int arxp_sysctl(const int *mib, unsigned count, void *old, size_t *old_size,
    const void *value, size_t value_size)
{
	CHECK(mib != NULL && count == 3 && mib[0] == CTL_KERN && mib[1] == KERN_WATCHDOG);
	CHECK(mib[2] == KERN_WATCHDOG_PERIOD || mib[2] == KERN_WATCHDOG_AUTO);
	fake.sysctls++;
	if (fake.no_driver) { errno = EOPNOTSUPP; return -1; }
	if (fake.sysctl_fail) return -1;
	int *stored = mib[2] == KERN_WATCHDOG_PERIOD ? &fake.period : &fake.automatic;
	if (value != NULL) {
		CHECK(old == NULL && old_size == NULL && value_size == sizeof(int));
		CHECK(*(const int *)value >= 0);
		if (mib[2] == KERN_WATCHDOG_AUTO) CHECK(*(const int *)value == 0);
		*stored = *(const int *)value;
		if (mib[2] == KERN_WATCHDOG_PERIOD && fake.clamp && *stored > fake.clamp) *stored = fake.clamp;
	} else {
		CHECK(value_size == 0 && old != NULL && old_size != NULL && *old_size == sizeof(int));
		memcpy(old, stored, sizeof(int));
		*old_size = fake.short_read ? sizeof(int) - 1 : sizeof(int);
	}
	return 0;
}

static void reset(void)
{
	memset(&fake, 0, sizeof(fake));
	fake.release = "8.0"; fake.system = "OpenBSD"; fake.machine = "amd64";
	fake.automatic = 1;
}

static void adapter_boundaries(void)
{
	int value = -1;
	reset();
	CHECK(arx_guardian_period_write(-1) == -1 && !fake.identities && !fake.sysctls);
	CHECK(arx_guardian_period_write(10) == 0 && fake.period == 10 && fake.sysctls == 1);
	CHECK(arx_guardian_period_write(0) == 0 && fake.period == 0 && fake.sysctls == 2);
	CHECK(arx_guardian_period_read(&value) == 0 && value == 0 && fake.sysctls == 3);
	CHECK(arx_guardian_auto_write(1) == -1 && fake.sysctls == 3);
	CHECK(arx_guardian_auto_write(0) == 0 && fake.automatic == 0);
	fake.short_read = 1;
	CHECK(arx_guardian_period_read(&value) == -1);
	reset(); fake.sysctl_fail = 1;
	CHECK(arx_guardian_period_write(0) == -1 && fake.sysctls == 1);
	const char *releases[] = {"7.9", "8.0-current", "8.1", "8.00"};
	for (unsigned i = 0; i < sizeof(releases)/sizeof(releases[0]); i++) {
		reset(); fake.period = 10; fake.release = releases[i];
		CHECK(arx_guardian_period_write(0) == -1 && !fake.sysctls && fake.period == 10 && errno == ENOTSUP);
	}
	for (int i = 1; i <= 4; i++) {
		reset(); fake.nonroot = i;
		CHECK(arx_guardian_period_write(0) == -1 && !fake.sysctls && !fake.names);
	}
	reset(); fake.system = "OtherBSD"; CHECK(arx_guardian_period_read(&value) == -1 && !fake.sysctls);
	reset(); fake.machine = "arm64"; CHECK(arx_guardian_period_read(&value) == -1 && !fake.sysctls);
	reset(); fake.no_driver = 1; value = 91;
	CHECK(arx_guardian_period_read(&value) == -1 && errno == EOPNOTSUPP && value == 91);
	reset(); fake.clamp = 5;
	CHECK(!arx_guardian_period_write(10) && !arx_guardian_period_read(&value) && value == 5);
	reset(); fake.uname_fail = 1;
	CHECK(arx_guardian_period_read(&value) == -1 && !fake.sysctls);
}

static struct arx_guardian_watchdog settling(void)
{
	struct arx_guardian_watchdog owner = {0};
	reset();
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == 0);
	CHECK(arx_guardian_watchdog_admit(&owner) == 0);
	for (unsigned progress = 1; progress <= 4; progress++)
		CHECK(arx_guardian_watchdog_progress(&owner, progress) == 0);
	return owner;
}

int main(void)
{
	adapter_boundaries();
	struct arx_guardian_watchdog owner = settling();
	uint64_t deadline = owner.admission_deadline;
	fake.now = deadline + UINT64_C(1000000000);
	CHECK(arx_guardian_watchdog_release(&owner) == 0 && fake.period == 0 && fake.automatic == 0);
	CHECK(owner.phase == ARX_GUARDIAN_RELEASED && owner.admission_deadline == deadline);
	int calls = fake.sysctls;
	CHECK(arx_guardian_watchdog_release(&owner) == -1 && fake.sysctls == calls);
	owner = settling(); fake.sysctl_fail = 1;
	CHECK(arx_guardian_watchdog_release(&owner) == -1 && owner.phase == ARX_GUARDIAN_UNSAFE);
	calls = fake.sysctls;
	CHECK(arx_guardian_watchdog_release(&owner) == -1 && fake.sysctls == calls);
	puts("actual guardian platform interception: PASS");
	return 0;
}
