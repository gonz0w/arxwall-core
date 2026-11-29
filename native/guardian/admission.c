/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"

/* No positive qualification issuer/factory exists. Environment, arguments,
 * supplied checksums or a successful hardware probe cannot bypass these gates.
 * Keep both installed paths closed until authority/verifier/ownership, actual
 * hardware, reset/storage fence, boot ordering and resources qualify together. */
#ifndef ARX_RECOVERY_SEALED
int arx_guardian_installed_admission(void) { return -1; }
int arx_guardian_boot_admission(void) { return -1; }
#endif
/* Original exclusive offline target and same-owned compiler handoff have no
 * qualified production provider. Empty storage or supplied bytes cannot issue it. */
#ifndef ARX_COMMISSION_SEALED
int arx_guardian_commission_admission(void) { return -1; }
#endif

/* An available emulated device alone supplies no joint installed admission. */
#ifndef ARX_RUNTIME_SEALED
int arx_guardian_watchdog_profile(int *period, int *maximum)
{
    if (period) *period = 0;
    if (maximum) *maximum = 0;
    return -1;
}
#endif
