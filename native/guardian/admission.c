/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"

/* No positive qualification issuer/factory exists. Environment, arguments,
 * supplied checksums or a successful hardware probe cannot bypass these gates.
 * Keep both installed paths closed until authority/verifier/ownership, actual
 * hardware, reset/storage fence, boot ordering and resources qualify together. */
int arx_guardian_installed_admission(void) { return -1; }
int arx_guardian_boot_admission(void) { return -1; }
