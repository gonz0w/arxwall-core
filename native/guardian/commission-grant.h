/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARXWALL_COMMISSION_GRANT_H
#define ARXWALL_COMMISSION_GRANT_H

/* The fixed installer channel can demonstrate live target custody. This
 * observation does not authorize commissioning or replace compiler custody. */
int arx_guardian_observe_installer_grant(void);
/* Only the process that originally received the grant can use or retire it.
 * These operations hold the exact descriptor while the original job runs. */
int arx_guardian_installer_grant_acquire(void);
int arx_guardian_installer_grant_current(void);
int arx_guardian_installer_grant_release(void);
int arx_guardian_installer_grant_complete(void);

#endif
