/* SPDX-License-Identifier: BSD-3-Clause */
/* Test translation unit ONLY. Never linked by installed guardian/boot entries.
 * The positive dormant composition test still intercepts every OS call. */
#include "../admission.h"
int arx_guardian_boot_admission(void) { return 0; }
int arx_guardian_installed_admission(void) { return -1; }
