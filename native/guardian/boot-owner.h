/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_BOOT_OWNER_H
#define ARX_GUARDIAN_BOOT_OWNER_H

/* One attempt in the original installed process. Keep the lock descriptor
 * until process exit. These checks do not authorize early boot or PF writes. */
int arx_guardian_boot_owner_acquire(void);
int arx_guardian_boot_owner_current(void);

#endif
