/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_PREAPPLY_H
#define ARX_GUARDIAN_PREAPPLY_H
#include <stddef.h>
#include <stdint.h>
#include "platform.h"
struct arx_guardian_install_owner;
struct arx_guardian_apply_plan;
struct arx_guardian_compiler_attempt;
struct arx_guardian_preapply;
struct arx_guardian_apply_grant;
struct arx_guardian_verifier_job;
struct arx_guardian_lan_profile;
/* Private DATA returned only from the actual retained plan owner. This is not
 * a plan constructor, caller grant, map, topology or enrollment authority. */
struct arx_guardian_preapply_binding {
 unsigned char epoch[32],confirmed_revision[32],confirmed_bundle[32],plan_id[32];
 unsigned char request_id[32],job[32],reserved_commit[32],key_digest[32],normalized_request[32];
 unsigned char candidate_revision[32],candidate_bundle[32],compiler_profile[64];
 unsigned char pf_hash[32],compiler_hash[32],expected_selector[32],native_binding[32],topology_binding[32];
 uint64_t sequence,created,expires;
 unsigned protocol_version;
};
/* Install owns these actual-owner getters; no supplied callback/provider/FD. */
const struct arx_guardian_apply_plan *arx_guardian_install_apply_plan(struct arx_guardian_install_owner *);
int arx_guardian_apply_plan_current(const struct arx_guardian_apply_plan *);
int arx_guardian_apply_plan_binding(const struct arx_guardian_apply_plan *,struct arx_guardian_preapply_binding *);
int arx_guardian_apply_plan_time(const struct arx_guardian_apply_plan *,struct arx_guardian_realtime *);
/* Fixed DATA sections from the SAME current observed plan and selected material.
 * The run owner must retain its borrow until known peer close. No bytes/FDs can
 * construct this plan. Private part0 selected policy,1 candidate,2 facts,3 review. */
#define ARX_GUARDIAN_PLAN_VIEW_MAX (2U*1024U*1024U)
struct arx_guardian_plan_view {
 struct arx_guardian_preapply_binding binding;
 uint32_t ticket,count,lengths[4],confirmed_facts;
};
int arx_guardian_apply_plan_view(const struct arx_guardian_apply_plan *,struct arx_guardian_plan_view *);
/* Source view part3 reads the selected material's own facts in place of review. */
int arx_guardian_apply_plan_facts_read(const struct arx_guardian_apply_plan *,size_t,unsigned char *,size_t);
int arx_guardian_apply_plan_view_read(const struct arx_guardian_apply_plan *,unsigned,size_t,unsigned char *,size_t);
const unsigned char *arx_guardian_apply_plan_compiler(const struct arx_guardian_apply_plan *,size_t *);
const struct arx_guardian_compiler_attempt *arx_guardian_apply_plan_compiler_attempt(const struct arx_guardian_apply_plan *);
int arx_guardian_apply_plan_verifier(const struct arx_guardian_apply_plan *,unsigned char [104]);
int arx_guardian_apply_plan_lan(const struct arx_guardian_apply_plan *,struct arx_guardian_lan_profile *);
int arx_guardian_apply_plan_ingress(const struct arx_guardian_apply_plan *,int);
/* One private fixed review lifetime per process. Progress/stop never wait. */
struct arx_guardian_preapply *arx_guardian_preapply_open(struct arx_guardian_install_owner *);
int arx_guardian_preapply_step(struct arx_guardian_preapply *);
int arx_guardian_preapply_stop(struct arx_guardian_preapply *);
int arx_guardian_preapply_retired(struct arx_guardian_preapply *);
/* Resource predicate only; caller separately owns/validates the actual plan. */
int arx_guardian_preapply_plan_retired(const struct arx_guardian_apply_plan *);
/* Identify the real review listener retained by this install owner. */
int arx_guardian_preapply_observed_listener(const struct arx_guardian_install_owner *,int *);
int arx_guardian_preapply_reissue(struct arx_guardian_preapply *);
struct arx_guardian_apply_grant *arx_guardian_preapply_grant(struct arx_guardian_preapply *);
/* Called by actual install consumer BEFORE its first preparation write. */
int arx_guardian_preapply_grant_consume(struct arx_guardian_apply_grant *,const struct arx_guardian_apply_plan *);
int arx_guardian_preapply_grant_operation(struct arx_guardian_apply_grant *,const struct arx_guardian_apply_plan *,unsigned char [32]);
int arx_guardian_preapply_grant_action(struct arx_guardian_apply_grant *,const struct arx_guardian_apply_plan *,unsigned char [32]);
/* Resource lifetime only, available after exact same-plan consumption. */
struct arx_guardian_verifier_job *arx_guardian_preapply_grant_job(struct arx_guardian_apply_grant *,const struct arx_guardian_apply_plan *);
#endif
