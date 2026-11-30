/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_ADMISSION_H
#define ARX_GUARDIAN_ADMISSION_H
int arx_guardian_installed_admission(void);
int arx_guardian_boot_admission(void);
int arx_guardian_commission_admission(void);
/* Fixed qualified profile issuer. No caller-supplied period or default. */
int arx_guardian_watchdog_profile(int *, int *);
#endif
