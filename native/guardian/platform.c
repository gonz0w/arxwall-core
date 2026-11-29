/* SPDX-License-Identifier: BSD-3-Clause */
#include "platform.h"
#include <errno.h>
#include <stddef.h>
#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int supported(void)
{
	struct utsname host;
	return !getuid() && !geteuid() && !getgid() && !getegid() &&
	    !uname(&host) && !strcmp(host.sysname, "OpenBSD") &&
	    !strcmp(host.release, "8.0") && !strcmp(host.machine, "amd64");
}

static int read_value(int leaf, int *value)
{
	int mib[3] = { CTL_KERN, KERN_WATCHDOG, leaf };
	size_t size = sizeof(*value);
	if (!supported() || value == NULL) {
		errno = ENOTSUP;
		return -1;
	}
	if (sysctl(mib, 3, value, &size, NULL, 0) || size != sizeof(*value))
		return -1;
	return 0;
}

static int write_value(int leaf, int value)
{
	int mib[3] = { CTL_KERN, KERN_WATCHDOG, leaf };
	if (!supported()) {
		errno = ENOTSUP;
		return -1;
	}
	return sysctl(mib, 3, NULL, NULL, &value, sizeof(value));
}

int arx_guardian_period_read(int *value)
{ return read_value(KERN_WATCHDOG_PERIOD, value); }
int arx_guardian_auto_read(int *value)
{ return read_value(KERN_WATCHDOG_AUTO, value); }
int arx_guardian_period_write(int value)
{ return value >= 0 ? write_value(KERN_WATCHDOG_PERIOD, value) : -1; }
int arx_guardian_auto_write(int value)
{ return value == 0 ? write_value(KERN_WATCHDOG_AUTO, value) : -1; }
int arx_guardian_clock(uint64_t *value)
{
	struct timespec now;
	if (value == NULL || !supported() || clock_gettime(CLOCK_MONOTONIC, &now) ||
	    now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000 ||
	    (uint64_t)now.tv_sec > (UINT64_MAX - (uint64_t)now.tv_nsec) / UINT64_C(1000000000))
		return -1;
	*value = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
	return 0;
}
#else
/* No host surrogate and no conditional test bypass in the real adapter. */
int arx_guardian_period_read(int *value) { (void)value; errno = ENOTSUP; return -1; }
int arx_guardian_auto_read(int *value) { (void)value; errno = ENOTSUP; return -1; }
int arx_guardian_period_write(int value) { (void)value; errno = ENOTSUP; return -1; }
int arx_guardian_auto_write(int value) { (void)value; errno = ENOTSUP; return -1; }
int arx_guardian_clock(uint64_t *value) { (void)value; errno = ENOTSUP; return -1; }
#endif
