/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_COMMISSION_OWNED_H
#define ARX_GUARDIAN_COMMISSION_OWNED_H

#include <sys/types.h>
#include <stddef.h>

struct arx_guardian_initial_owner;
struct arx_guardian_v2_commission_owner;
int arx_guardian_commission_owned_prepare(void);
int arx_guardian_commission_compiler_image(int);
ssize_t arx_guardian_commission_owned_read(void *, unsigned char *, size_t);
int arx_guardian_commission_owned_entry(struct arx_guardian_initial_owner *,
    struct arx_guardian_v2_commission_owner *);

#endif
