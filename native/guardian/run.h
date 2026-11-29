/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_RUN_H
#define ARX_GUARDIAN_RUN_H
#include <stdint.h>
struct arx_guardian_install_owner;
struct arx_guardian_apply_plan;
struct arx_guardian_run;
/* SAME original boot/install owner in this process only. Not an admission,
 * map, peer, hardware or from-bytes constructor. Retain out after reservation,
 * including partial endpoint or compiler ownership on failure. */
int arx_guardian_run_begin(struct arx_guardian_install_owner *, struct arx_guardian_run **);
/* One original owner serializes intent, direct-LAN review, and admitted activation.
 * Status is DATA. Only the qualified profile and actual administrator grant
 * can enter the activation path. 0 running, -1 stopped/uncertain. */
int arx_guardian_run_step(struct arx_guardian_run *);
int arx_guardian_run_stop(struct arx_guardian_run *);
/*0 only actual endpoint refs known closed and original plan/compiler retired.
 * The install/map/store remain owned by the SAME caller until install_release. */
int arx_guardian_run_retired(struct arx_guardian_run *);
/* Borrow fixed interface-flag reads only through this original live run. */
int arx_guardian_run_observation_flags(struct arx_guardian_install_owner *,const char *,uint32_t *);
/* Original stream references only; no timer/status/parsed receipt can release
 * them. The offline boot executable has no run stream and supplies no issuer. */
int arx_guardian_run_plan_borrow_retired(const struct arx_guardian_apply_plan *);
/* Actual root-owned membership/current/revocation source, not callback slots. */
int arx_guardian_install_service_current(struct arx_guardian_install_owner *);
int arx_guardian_install_plan_stop(struct arx_guardian_install_owner *,
    const struct arx_guardian_apply_plan *);
/* Negative-only lookup over this original owner's already-retained plan/key
 * metadata:1seen,0known absent,-1refused/unknown. Never allocates an attempt,
 * returns an authorization result or changes durable retention/replay policy. */
int arx_guardian_install_plan_key_seen(struct arx_guardian_install_owner *,
    const unsigned char [64]);
#endif
