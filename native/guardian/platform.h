/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_PLATFORM_H
#define ARX_GUARDIAN_PLATFORM_H
#include <stdint.h>
/* Fixed private OS boundary; no caller-selected MIB, executable or path. */
int arx_guardian_period_read(int *);
int arx_guardian_auto_read(int *);
int arx_guardian_period_write(int);
int arx_guardian_auto_write(int);
int arx_guardian_clock(uint64_t *);
/* Diagnostic creation DATA only; not the monotonic admission/expiry clock. */
struct arx_guardian_realtime { uint64_t seconds; uint32_t nanoseconds; };
#define ARX_GUARDIAN_PLAN_UTC_MAX UINT64_C(253402300499)
int arx_guardian_plan_realtime(struct arx_guardian_realtime *);
#endif
