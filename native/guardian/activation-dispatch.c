/* SPDX-License-Identifier: BSD-3-Clause */
#include "activation-dispatch.h"

#include "admission.h"
#include "install.h"
#ifdef ARX_RUNTIME_SEALED
#include "network.h"
#endif
#include "install-platform.h"
#include "lan.h"
#include "preapply.h"
#include <stdlib.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)

static int unsafe(struct arx_guardian_dispatch *d)
{
    d->phase = ARX_DISPATCH_UNSAFE;
    if (d->watchdog && d->watchdog->phase != ARX_GUARDIAN_NEW &&
        d->watchdog->phase != ARX_GUARDIAN_RELEASED)
        arx_guardian_watchdog_uncertain(d->watchdog);
    if (d->lan && !d->lan_closed) (void)arx_guardian_lan_stop(d->lan);
    return -1;
}

int arx_guardian_dispatch_review(struct arx_guardian_dispatch *d,
    struct arx_guardian_install_owner *owner)
{
    int period, maximum;
    if (!d || !owner || d->stopping || d->phase != ARX_DISPATCH_IDLE ||
        arx_guardian_installed_admission() || arx_guardian_boot_admission() ||
        arx_guardian_watchdog_profile(&period, &maximum) ||
        period <= 0 || maximum < period)
        return -1;
    d->review = arx_guardian_preapply_open(owner);
    if (!d->review) return -1;
    d->owner = owner;
    d->period = period;
    d->maximum = maximum;
    d->phase = ARX_DISPATCH_REVIEW;
    return 0;
}

static int advance_review(struct arx_guardian_dispatch *d)
{
    struct arx_guardian_apply_grant *grant;
    const struct arx_guardian_activation_prearm *prearm;
    int step = arx_guardian_preapply_step(d->review);
    if (!step) return 1;
    if (step < 0 || !(grant = arx_guardian_preapply_grant(d->review)) ||
        arx_guardian_install_entropy(d->recovery_id) ||
        !(d->watchdog = calloc(1, sizeof(*d->watchdog)))) {
        d->phase = ARX_DISPATCH_DRAIN_REVIEW;
        (void)arx_guardian_preapply_stop(d->review);
        return 1;
    }
    d->prepared = arx_guardian_install_prepare_authorized(d->owner, grant);
    if (!d->prepared) return unsafe(d);
    prearm = arx_guardian_activation_prepare(d->prepared, d->watchdog);
    if (!prearm || arx_guardian_watchdog_arm(d->watchdog, d->period, d->maximum))
        return unsafe(d);
    d->phase = ARX_DISPATCH_ACTIVE;
    struct arx_guardian_activation *activation = arx_guardian_activation_begin(prearm);
    if (!activation && !d->owner->activation) return unsafe(d);
    d->last_feed = d->watchdog->last_clock;
#ifdef ARX_RUNTIME_SEALED
    if (activation && d->owner->network_enabled) {
        /* Only an activated ruleset may trigger an address/service change. */
        d->network_waiting = !arx_network_publish(d->owner);
        return 1;
    }
#endif
    if (activation) d->lan = arx_guardian_lan_open(activation);
    return 1;
}

static int advance_active(struct arx_guardian_dispatch *d)
{
    if (d->watchdog->phase == ARX_GUARDIAN_ARMED &&
        arx_guardian_watchdog_expire(d->watchdog) < 0)
        return unsafe(d);
    if (d->watchdog->phase == ARX_GUARDIAN_ARMED &&
        (d->stopping || (!d->lan && !d->network_waiting))) {
        if (arx_guardian_watchdog_recover(d->watchdog)) return unsafe(d);
    }
    if (d->watchdog->phase == ARX_GUARDIAN_ARMED) {
        uint64_t interval = (uint64_t)d->watchdog->period * (SECOND / 4);
        if (interval > SECOND) interval = SECOND;
        if (d->watchdog->last_clock - d->last_feed >= interval) {
            if (arx_guardian_watchdog_heartbeat(d->watchdog) &&
                d->watchdog->phase != ARX_GUARDIAN_RECOVERING)
                return unsafe(d);
            d->last_feed = d->watchdog->last_clock;
        }
#ifdef ARX_RUNTIME_SEALED
        if (d->watchdog->phase == ARX_GUARDIAN_ARMED && d->network_waiting &&
            arx_network_ready(d->owner)) {
            d->network_waiting = 0;
            d->lan = arx_guardian_lan_open(d->owner->activation);
        }
#endif
        if (d->watchdog->phase == ARX_GUARDIAN_ARMED && d->lan && !d->lan_closed) {
            if (arx_guardian_lan_step(d->lan) < 0) {
                (void)arx_guardian_lan_stop(d->lan);
                d->lan_closed = !arx_guardian_lan_retired(d->lan);
            }
        }
    }
    if (d->watchdog->phase == ARX_GUARDIAN_RECOVERING) {
        if (d->lan && !d->lan_closed) (void)arx_guardian_lan_stop(d->lan);
        if (arx_guardian_activation_recover(d->prepared, d->recovery_id))
            return unsafe(d);
    }
    if (d->watchdog->phase == ARX_GUARDIAN_RELEASED)
        d->phase = ARX_DISPATCH_SETTLED;
    else if (d->watchdog->phase != ARX_GUARDIAN_ARMED)
        return unsafe(d);
    return 1;
}

int arx_guardian_dispatch_step(struct arx_guardian_dispatch *d)
{
    if (!d) return -1;
    switch (d->phase) {
    case ARX_DISPATCH_IDLE: return 0;
    case ARX_DISPATCH_REVIEW: return advance_review(d);
    case ARX_DISPATCH_DRAIN_REVIEW:
        if (arx_guardian_preapply_retired(d->review)) {
            (void)arx_guardian_preapply_step(d->review);
            return 1;
        }
        d->review = NULL;
        d->phase = ARX_DISPATCH_IDLE;
        return 0;
    case ARX_DISPATCH_ACTIVE: return advance_active(d);
    case ARX_DISPATCH_SETTLED:
        if (d->lan && !d->lan_closed && arx_guardian_lan_retired(d->lan)) {
            (void)arx_guardian_lan_step(d->lan);
            return 1;
        }
        if (arx_guardian_activation_release(d->owner->activation)) return unsafe(d);
        {
            /* The completed install owner still proves its released watchdog.
             * Clear our reference and preserve that attempt's original state. */
            int stopping = d->stopping;
            memset(d, 0, sizeof(*d));
            d->stopping = stopping;
        }
        return 0;
    case ARX_DISPATCH_UNSAFE: return -1;
    }
    return -1;
}

int arx_guardian_dispatch_stop(struct arx_guardian_dispatch *d)
{
    if (!d) return -1;
    d->stopping = 1;
    if (d->phase == ARX_DISPATCH_REVIEW) {
        d->phase = ARX_DISPATCH_DRAIN_REVIEW;
        (void)arx_guardian_preapply_stop(d->review);
    }
    return arx_guardian_dispatch_step(d);
}
