/* SPDX-License-Identifier: BSD-3-Clause */
#include "verifier-job.h"
#include "preapply.h"
#include "lan-platform.h"
#include <string.h>
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_VERIFIER_JOB_TEST)
#ifndef ARX_VERIFIER_JOB_TEST
#include <unistd.h>
#endif
#define JOBS 4096U
static struct arx_guardian_verifier_job {
 const struct arx_guardian_apply_plan *plan;
 unsigned issues,births;
 unsigned char nonce[16][32],valid[16];
} jobs[JOBS];
static unsigned used;
static int known(struct arx_guardian_verifier_job *j)
{ for(unsigned i=0;i<used;i++)if(j==&jobs[i])return 1;return 0; }
struct arx_guardian_verifier_job *arx_guardian_verifier_job_begin(const struct arx_guardian_apply_plan *p)
{
#ifndef ARX_VERIFIER_JOB_TEST
 if(arx_guardian_lan_platform_admission())return NULL;
#endif
 if(!p || used>=JOBS || arx_guardian_apply_plan_current(p))return NULL;
 for(unsigned i=0;i<used;i++)if(jobs[i].plan==p)return NULL;
 jobs[used].plan=p;return &jobs[used++];
}
int arx_guardian_verifier_job_available(struct arx_guardian_verifier_job *j,unsigned children,unsigned issues)
{ return !known(j) || children>16U-j->births || issues>16U-j->issues ? -1:0; }
int arx_guardian_verifier_job_nonce(struct arx_guardian_verifier_job *j,unsigned char out[32])
{
 unsigned char nonce[32],zero[32]={0};unsigned slot;
 if(!out || arx_guardian_verifier_job_available(j,0,1))return -1;
 slot=j->issues++; /* failure is spent, not an invitation to retry entropy */
 if(getentropy(nonce,32) || !memcmp(nonce,zero,32))return -1;
 for(unsigned i=0;i<slot;i++)if(j->valid[i] && !memcmp(j->nonce[i],nonce,32))return -1;
 memcpy(j->nonce[slot],nonce,32);j->valid[slot]=1;memcpy(out,nonce,32);return 0;
}
int arx_guardian_verifier_job_birth(struct arx_guardian_verifier_job *j)
{ if(arx_guardian_verifier_job_available(j,1,0))return -1;++j->births;return 0; }
#else
struct arx_guardian_verifier_job *arx_guardian_verifier_job_begin(const struct arx_guardian_apply_plan *p){(void)p;return NULL;}
int arx_guardian_verifier_job_available(struct arx_guardian_verifier_job *j,unsigned c,unsigned i){(void)j;(void)c;(void)i;return -1;}
int arx_guardian_verifier_job_nonce(struct arx_guardian_verifier_job *j,unsigned char n[32]){(void)j;(void)n;return -1;}
int arx_guardian_verifier_job_birth(struct arx_guardian_verifier_job *j){(void)j;return -1;}
#endif
