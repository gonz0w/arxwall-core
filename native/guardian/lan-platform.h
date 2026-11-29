/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_LAN_PLATFORM_H
#define ARX_GUARDIAN_LAN_PLATFORM_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
/* Private DATA from a complete actual installed-map scan, never caller input
 * or a current-map/physical-location authority. Port is host order; v4 occupies
 * address[0..3] with a zero tail. Root lifetime owns all descriptor/PID receipts. */
struct arx_guardian_lan_profile {
    unsigned family;
    unsigned char address[16];
    uint16_t port;
    char interface[16];
    unsigned ifindex;
    uint32_t rule_count, management_count;
    uint32_t management_rules[4096];
};
int arx_guardian_lan_plan(int, uint32_t, uint32_t, const unsigned char (*)[64], struct arx_guardian_lan_profile *);
struct arx_guardian_apply_plan;
struct arx_guardian_activation;
int arx_guardian_lan_plan_review(const struct arx_guardian_apply_plan *,int,uint32_t,uint32_t,const unsigned char (*)[64],struct arx_guardian_lan_profile *);
int arx_guardian_lan_plan_candidate(struct arx_guardian_activation *,int,uint32_t,uint32_t,const unsigned char (*)[64],struct arx_guardian_lan_profile *);
int arx_guardian_lan_ingress(int, uint32_t, int, const struct arx_guardian_lan_profile *);
/* Setup returns0/-1; always preserve any acquired FD in out, even on failure. */
int arx_guardian_lan_listener(const struct arx_guardian_lan_profile *, int *);
int arx_guardian_lan_accept(int);
/* Both out refs initialized -1; any acquired refs returned even on refusal. */
int arx_guardian_lan_credentials(int *, int *);
pid_t arx_guardian_lan_birth(int, int, int, int);
int arx_guardian_lan_wait(pid_t, int *);
int arx_guardian_lan_signal(pid_t, int);
int arx_guardian_lan_close(int);
/* Nanoseconds, same monotonic domain as watchdog/guardian deadline. */
int arx_guardian_lan_clock(uint64_t *);
/* Source-only, always refused. No runtime provider or activation override. */
int arx_guardian_lan_platform_admission(void);
#endif
