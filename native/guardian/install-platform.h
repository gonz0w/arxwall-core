/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_INSTALL_PLATFORM_H
#define ARX_GUARDIAN_INSTALL_PLATFORM_H
#include "store-platform.h"
#define ARX_GUARDIAN_INSTALL_RULES_MAX 4096
#define ARX_GUARDIAN_INSTALL_LABEL_BYTES 64
/* Fixed private operations, never client commands/paths/flags/PIDs. */
/* The internal boot selection chooses one of these two fixed staging names. */
int arx_guardian_install_stage(int, enum arx_guardian_store_slot);
int arx_guardian_install_program(void);
int arx_guardian_install_program_same(int);
pid_t arx_guardian_install_birth(int, int);
int arx_guardian_install_wait(pid_t, int *);
int arx_guardian_install_signal(pid_t, int);
int arx_guardian_install_clock(uint64_t *);
int arx_guardian_install_pause(void);
int arx_guardian_install_pf(void);
int arx_guardian_install_running(int);
int arx_guardian_install_states(int);
int arx_guardian_install_noanchors(int);
int arx_guardian_install_rules(int, uint32_t *, uint32_t *);
int arx_guardian_install_rule(int, uint32_t, uint32_t, uint32_t *, unsigned char *);
int arx_guardian_install_end(int, uint32_t);
/* Fixed observed DATA only. The root caller supplies its actually retained PF
 * descriptor/ticket; this projection creates no map/selector/authority owner.
 * Failure always leaves both digests zero. No declared facts/provider input. */
struct arx_guardian_install_context { unsigned char native[32], topology[32]; };
struct arx_guardian_install_owner;
/* Existing original PF ticket + original run owner; output is bounded DATA,
 * never a constructor/proof. Snapshot may be NULL for a refreshed binding. */
int arx_guardian_install_observed_capture(struct arx_guardian_install_owner *,int,
    uint32_t,uint32_t,unsigned char *,size_t, size_t *,struct arx_guardian_install_context *);
int arx_guardian_install_context_capture(int, uint32_t, uint32_t,
    struct arx_guardian_install_context *);
/* Actual supported-root source path only; host/refusal failures zero output. */
int arx_guardian_install_entropy(unsigned char [32]);
#endif
