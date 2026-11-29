/* SPDX-License-Identifier: BSD-3-Clause */
/* Test translation unit only. No installed entry or real OS adapter links it. */
#include "../admission.h"
int arx_guardian_commission_admission(void) { return 0; }
int arx_guardian_boot_admission(void) { return -1; }
int arx_guardian_installed_admission(void) { return -1; }
