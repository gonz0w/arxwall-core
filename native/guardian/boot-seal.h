/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_BOOT_SEAL_H
#define ARX_GUARDIAN_BOOT_SEAL_H

/* The guardian must already hold the original boot lock. */
int arx_guardian_boot_seal_acquire(void);

#endif
