/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_PLATFORM_TEST_SYSCTL_H
#define ARX_GUARDIAN_PLATFORM_TEST_SYSCTL_H
#ifndef ARX_GUARDIAN_PLATFORM_TEST
#error "test-only sysctl boundary"
#endif
#include <stddef.h>
/* Distinct fixture selectors, not target ABI-number qualification. */
enum { CTL_KERN = 301, KERN_WATCHDOG = 302,
    KERN_WATCHDOG_PERIOD = 303, KERN_WATCHDOG_AUTO = 304 };
int arxp_sysctl(const int *, unsigned, void *, size_t *, const void *, size_t);
#endif
