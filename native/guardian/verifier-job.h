/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_VERIFIER_JOB_H
#define ARX_GUARDIAN_VERIFIER_JOB_H
struct arx_guardian_apply_plan;
struct arx_guardian_verifier_job;
/* Fixed same-job resource accounting, never grant/activation or birth proof. */
struct arx_guardian_verifier_job *arx_guardian_verifier_job_begin(const struct arx_guardian_apply_plan *);
int arx_guardian_verifier_job_available(struct arx_guardian_verifier_job *,unsigned,unsigned);
int arx_guardian_verifier_job_nonce(struct arx_guardian_verifier_job *,unsigned char [32]);
int arx_guardian_verifier_job_birth(struct arx_guardian_verifier_job *);
#endif
