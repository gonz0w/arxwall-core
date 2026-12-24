/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_NETWORK_H
#define ARX_NETWORK_H
#include <stddef.h>
struct arx_guardian_install_owner;
int arx_network_managed(const unsigned char *, size_t);
int arx_network_boot(struct arx_guardian_install_owner *);
int arx_network_publish(const struct arx_guardian_install_owner *);
int arx_network_settle(const struct arx_guardian_install_owner *);
int arx_network_ready(const struct arx_guardian_install_owner *);
int arx_network_plan(const struct arx_guardian_install_owner *,
    const unsigned char *, size_t, const unsigned char *);
#endif
