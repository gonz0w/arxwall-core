/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_ACTIVATION_DISPATCH_H
#define ARX_GUARDIAN_ACTIVATION_DISPATCH_H
#include "watchdog.h"

struct arx_guardian_install_owner;
struct arx_guardian_preapply;
struct arx_guardian_prepared_job;
struct arx_guardian_lan_owner;

enum arx_guardian_dispatch_phase {
    ARX_DISPATCH_IDLE, ARX_DISPATCH_REVIEW, ARX_DISPATCH_DRAIN_REVIEW,
    ARX_DISPATCH_ACTIVE, ARX_DISPATCH_SETTLED, ARX_DISPATCH_UNSAFE
};

struct arx_guardian_dispatch {
    enum arx_guardian_dispatch_phase phase;
    struct arx_guardian_install_owner *owner;
    struct arx_guardian_preapply *review;
    const struct arx_guardian_prepared_job *prepared;
    struct arx_guardian_lan_owner *lan;
    struct arx_guardian_watchdog *watchdog;
    int period, maximum, stopping, lan_closed, network_waiting;
    uint64_t last_feed;
    unsigned char recovery_id[32];
};

/* Start administrator review only. The only activation authority is the real
 * grant emitted by the original direct-LAN preapply owner. */
int arx_guardian_dispatch_review(struct arx_guardian_dispatch *,
    struct arx_guardian_install_owner *);
/* Called by the original guardian even without Core or an intent connection.
 * 0 allows the idle intent loop, 1 retains exclusive ownership, -1 is unsafe. */
int arx_guardian_dispatch_step(struct arx_guardian_dispatch *);
int arx_guardian_dispatch_stop(struct arx_guardian_dispatch *);
#endif
