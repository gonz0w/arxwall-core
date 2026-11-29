/* SPDX-License-Identifier: BSD-3-Clause */
#include "compiler.h"
/* No qualified fixed image/loader/account/leaf/resource/target issuer exists.
 * Parsed frames and source fixtures cannot open this operational boundary. */
#if !defined(ARX_COMMISSION_SEALED) && !defined(ARX_RUNTIME_SEALED)
int arx_guardian_compiler_admission(void) { return -1; }
#endif
