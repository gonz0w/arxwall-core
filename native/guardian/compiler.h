/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_COMPILER_H
#define ARX_GUARDIAN_COMPILER_H
#include <stddef.h>
/* Private guardian event-loop/process attempts, not a transferable owner,
 * current-policy map, caller authority, installed constructor or FD provider. */
#define ARX_GUARDIAN_COMPILER_DECLARED_REQUEST_MAX (16U + 256U*1024U + 64U*1024U)
#define ARX_GUARDIAN_COMPILER_REQUEST_MAX (20U + 256U*1024U + 64U*1024U + 64U*1024U)
#define ARX_GUARDIAN_COMPILER_OUTPUT_MAX (24U + 256U*1024U + 64U*1024U + 1024U*1024U + 2048U*1024U)
/* Engineering runtime ATTEMPT ceiling, including failed/pre-job attempts.
 * It is not a job retention policy, disk quota or native capacity proof. */
#define ARX_GUARDIAN_COMPILER_JOBS_MAX 4096U
struct arx_guardian_compiler_attempt;
/* Only an actual internally reserved attempt can be returned. *out is NULL on
 * pre-reservation refusal, otherwise that same retained owner even after error.
 * No caller-supplied path, PID, FD, provider or registration operation exists. */
int arx_guardian_compiler_attempt_begin(const unsigned char *, size_t,
    const struct arx_guardian_compiler_attempt **);
int arx_guardian_compiler_attempt_step(const struct arx_guardian_compiler_attempt *);
/* Borrowed immutable DATA only while this same attempt remains current; the
 * consumer must stop using the address before release/shared-workspace reuse. */
const unsigned char *arx_guardian_compiler_attempt_output(
    const struct arx_guardian_compiler_attempt *, size_t *);
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *);
/* Caller must finish its actual DATA copy/readback/current checks first. Release
 * yields only the shared buffer availability, never physical/map authority.
 * A fully known failed/NoChild+once-closed attempt can likewise yield storage;
 * UNKNOWN cannot. Original attempt metadata is never reset/reused/forgotten. */
int arx_guardian_compiler_attempt_release(const struct arx_guardian_compiler_attempt *);
/* Historical zero-argument path remains permanently bound to its own single
 * attempt. It never aliases a newer job; its release remains DATA-only. */
/* begin:0 means only an owned child started. step:0 pending,1 immutable DATA,
 * -1 refused/failed/unknown. All OS/native qualification remains separate. */
int arx_guardian_compiler_begin(const unsigned char *, size_t);
int arx_guardian_compiler_step(void);
/* NULL and count0 unless the actual original child is zero-exit/reaped, exact
 * full output+EOF observed and all original descriptors once closed. */
const unsigned char *arx_guardian_compiler_output(size_t *);
/*0 corroborates that SAME retained immutable DATA owner, never map authority. */
int arx_guardian_compiler_current(void);
/* Clear availability once, only after DATA; never retry Close/reset the attempt. */
int arx_guardian_compiler_release(void);
/* Fixed closed source gate. No runtime registration or supplied proof. */
int arx_guardian_compiler_admission(void);
#endif
