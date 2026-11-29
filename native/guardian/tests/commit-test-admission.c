/* SPDX-License-Identifier: BSD-3-Clause */
/* Test translation unit ONLY, never linked by installed entries or real OS
 * adapters. The positive source fixture intercepts every OS/hardware call. */
#include "../admission.h"
int arx_guardian_installed_admission(void) { return 0; }
int arx_guardian_boot_admission(void) { return -1; }
