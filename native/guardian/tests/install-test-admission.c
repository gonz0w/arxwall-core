/* SPDX-License-Identifier: BSD-3-Clause */
/* Test only. Never linked to installed entries or a native adapter. */
#include "../admission.h"
int arx_guardian_installed_admission(void) { return 0; }
int arx_guardian_boot_admission(void) { return 0; }
int arx_guardian_commission_admission(void) { return -1; }
