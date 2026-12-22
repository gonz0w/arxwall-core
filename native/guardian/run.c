/* SPDX-License-Identifier: BSD-3-Clause */
#include "run.h"
#include "run-platform.h"
#include "admission.h"
#include "activation-dispatch.h"
#include "install.h"
#include "preapply.h"
#include "platform.h"
#include <stdint.h>
#include <string.h>

#define HEADER 88U
#define RESPONSE 176U
#define HEADER2 160U
#define RESPONSE2 256U
#define ARTIFACT_HEADER 96U
#define VIEW_HEADER 512U
#define ATTEMPT_HEADER 192U
#define SECOND UINT64_C(1000000000)
enum { IDLE,COMPILING,READY,FAILED,UNSAFE };
enum { RECEIVING=1,SENDING };
static struct arx_guardian_run {
 struct arx_guardian_install_owner *owner;
 struct arx_guardian_run_io io;
 struct arx_guardian_dispatch activation;
 int observed_plan;
 const struct arx_guardian_apply_plan *plan;
 const struct arx_guardian_apply_plan *artifact_plan;
 const unsigned char *artifact;
 size_t artifact_size;
 int attempted,stopping,unsafe,state,connection;
 uint64_t last,deadline;
 size_t received,wanted,sent,request_size;
 unsigned char buffer[HEADER2+ARX_GUARDIAN_COMPILER_DECLARED_REQUEST_MAX+1U],response[VIEW_HEADER];
 unsigned char key[64],request_hash[32];
} actual_run;
static int known(const struct arx_guardian_run *r)
{return r==&actual_run&&r->attempted&&r->owner;}
int arx_guardian_run_plan_borrow_retired(const struct arx_guardian_apply_plan *p)
{
 /* Query the actual singleton's borrow, never a supplied run or FD. Before
  * begin no stream exists. Uncertain shutdown/close is not retirement. */
 struct arx_guardian_run *r=&actual_run;
 if(!p||r->unsafe||r->stopping||r->artifact_plan==p)return -1;
 return 0;
}
int arx_guardian_run_observation_flags(struct arx_guardian_install_owner *owner,const char *name,uint32_t *out)
{
 struct arx_guardian_run *r=&actual_run;if(out)*out=0;
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||!out||!known(r)||
  r->owner!=owner||r->unsafe||r->stopping)return -1;
 return arx_guardian_run_io_flags(&r->io,name,out);
}
static uint32_t length32(const unsigned char *p)
{return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static uint64_t length64(const unsigned char *p)
{uint64_t n=0;for(unsigned i=0;i<8;i++)n=(n<<8)|p[i];return n;}
static void put64(unsigned char *p,uint64_t n)
{for(unsigned i=0;i<8;i++)p[7-i]=(unsigned char)(n>>(8*i));}
static void put32(unsigned char *p,uint32_t n)
{for(unsigned i=0;i<4;i++)p[3-i]=(unsigned char)(n>>(8*i));}
static int nonzero(const unsigned char *p,size_t n)
{unsigned v=0;for(size_t i=0;i<n;i++)v|=p[i];return v!=0;}
static int key_valid(const unsigned char *p)
{unsigned nz=0;for(unsigned i=0;i<64;i++){if(!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<='f')))return -1;nz|=p[i]!='0';}return nz?0:-1;}
static int clock_now(struct arx_guardian_run *r,uint64_t *out)
{if(arx_guardian_clock(out)||*out<r->last)return -1;r->last=*out;return 0;}
static int fail(struct arx_guardian_run *r)
{r->unsafe=1;r->state=UNSAFE;(void)arx_guardian_run_stop(r);return -1;}
static int close_peer(struct arx_guardian_run *r)
{
 if(arx_guardian_run_io_close_peer(&r->io))return -1;
 /* Only known peer closure ends the borrow. Unknown close retains the SAME
  * plan/compiler and blocks drain/workspace reuse; never retry by FD number. */
 r->artifact_plan=NULL;r->artifact=NULL;r->artifact_size=0;return 0;
}
static int plan_drain(struct arx_guardian_run *r)
{
 if(r->artifact_plan)return -1;
 if(!r->plan)return 1;
 if(arx_guardian_install_plan_stop(r->owner,r->plan))return -1;
 int retired=arx_guardian_install_plan_retire(r->plan);
 if(retired==1){r->plan=NULL;r->state=r->unsafe?UNSAFE:FAILED;return 1;}
 return retired;
}
int arx_guardian_run_begin(struct arx_guardian_install_owner *owner,struct arx_guardian_run **out)
{
 if(out)*out=NULL;
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||!out||!owner||
  actual_run.attempted||arx_guardian_install_service_current(owner)||owner->plan)return -1;
 struct arx_guardian_run *r=&actual_run;r->attempted=1;r->owner=owner;*out=r;
 r->io.runtime=r->io.directory=r->io.listener=r->io.peer=-1;
 uint64_t now;
 if(clock_now(r,&now)||arx_guardian_run_io_open(&r->io)||arx_guardian_install_service_current(owner))return fail(r);
 return 0;
}
static int plan_pump(struct arx_guardian_run *r)
{
 if(!r->plan)return 0;
 if(r->stopping||r->state==FAILED)return plan_drain(r)<0?-1:0;
 if(r->state==COMPILING){int step=arx_guardian_install_plan_step(r->plan);
  if(step==1)r->state=READY;else if(step<0)r->state=FAILED;}
 else if(r->state==READY&&arx_guardian_apply_plan_current(r->plan))r->state=FAILED;
 if(r->state==FAILED&&plan_drain(r)<0)return -1;
 return 0;
}
static int version(const struct arx_guardian_run *r)
{return !memcmp(r->buffer,"ARXGI01\n",8)?1:!memcmp(r->buffer,"ARXGI02\n",8)?2:0;}
static int header_valid(struct arx_guardian_run *r)
{
 const unsigned char *b=r->buffer;uint32_t n=length32(b+16);
 int v=version(r);
 if(!v||nonzero(b+9,7)||nonzero(b+20,4))return -1;
 if((v==1&&b[8]==2)||(v==2&&(b[8]==3||b[8]==5||b[8]==6||b[8]==8||b[8]==12)))return n||nonzero(b+24,64)?-1:0;
 if(v==2&&b[8]==9)return n||key_valid(b+24)?-1:0;
 if(v==2&&(b[8]==10||b[8]==11||b[8]==13))return n!=32||key_valid(b+24)?-1:0;
 if(v==2&&b[8]==7)return !n||n>256U*1024U||key_valid(b+24)?-1:0;
 return b[8]!=(v==1?1:4)||n<18||n>ARX_GUARDIAN_COMPILER_DECLARED_REQUEST_MAX||key_valid(b+24)?-1:0;
}
static int header2_valid(const struct arx_guardian_run *r)
{
 const unsigned char *b=r->buffer;
 if(b[8]==3)return nonzero(b+88,72)?-1:0;
 if(b[8]==5||b[8]==6||b[8]==8||b[8]==12)return !nonzero(b+88,32)||nonzero(b+120,40)?-1:0;
 return !nonzero(b+88,32)||!nonzero(b+128,32)?-1:0;
}
/* The same ready observed plan can either enter LAN review once or be
 * withdrawn. Neither action is available after dispatch takes ownership. */
static int review_intent(struct arx_guardian_run *r)
{
 const unsigned char *b=r->buffer;
 struct arx_guardian_preapply_binding binding;
 if(r->state!=READY||!r->observed_plan||!r->plan||r->owner->plan!=r->plan||
    r->artifact_plan||r->activation.phase!=ARX_DISPATCH_IDLE||
    memcmp(b+24,r->key,64)||arx_guardian_apply_plan_binding(r->plan,&binding)||
    memcmp(b+HEADER2,binding.plan_id,32)||memcmp(b+88,binding.epoch,32)||
    length64(b+120)!=binding.sequence||memcmp(b+128,binding.confirmed_revision,32))return 1;
 if(b[8]==11){
  if(arx_guardian_dispatch_review(&r->activation,r->owner))return 1;
  r->observed_plan=0;
  return 0;
 }
 if(b[8]!=13)return 1;
 /* Preserve the install owner's spent key. Never announce IDLE on a
  * partial drain or if the original owner still holds the plan. */
 r->state=FAILED;
 if(plan_drain(r)!=1||r->owner->plan)return 3;
 r->observed_plan=0;
 r->state=IDLE;
 return 0;
}
static int dispatch(struct arx_guardian_run *r)
{
 int v=version(r);size_t header=v==2?HEADER2:HEADER;
 const unsigned char *b=r->buffer,*request=b+header,*key=b+24;size_t n=length32(b+16);unsigned char digest[32];
 if((v==1&&b[8]==2)||(v==2&&(b[8]==3||b[8]==5||b[8]==6||b[8]==8||b[8]==9||b[8]==10||b[8]==12)))return 0;
 if(v==2&&(b[8]==11||b[8]==13))return review_intent(r);
 int observed=v==2&&b[8]==7;
 if(!observed&&(memcmp(request,"ARXCQ01\n",8)||!length32(request+8)||length32(request+8)>256U*1024U||
  !length32(request+12)||length32(request+12)>64U*1024U||n!=16U+(size_t)length32(request+8)+length32(request+12)))return 1;
 /* V2 binds the whole exact header (version, key and expected tuple) in the
  * existing retained digest. No second input or persistent tuple is needed. */
 if(arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH,v==2?b:request,v==2?header+n:n,digest))return 3;
 if(r->plan)return memcmp(key,r->key,64)||n!=r->request_size||memcmp(digest,r->request_hash,32)?2:0;
 if(v==2){
  struct arx_guardian_authority expected;
  memcpy(expected.epoch,b+88,32);expected.sequence=length64(b+120);memcpy(expected.revision,b+128,32);
  const struct arx_guardian_apply_plan *assigned=NULL;
  int result=observed?arx_guardian_install_plan_observed_begin_at(r->owner,request,n,key,&expected,&assigned):
   arx_guardian_install_plan_begin_at(r->owner,request,n,key,&expected,&assigned);
  if(result==1)return 4;
  /* Stale or unreserved failure cannot replace the last actual identity. */
  if(assigned){
   memcpy(r->key,key,64);memcpy(r->request_hash,digest,32);r->request_size=n;r->plan=assigned;
   r->observed_plan=result==0&&observed;
   r->state=result==0?COMPILING:FAILED;
  }
  return result==0?0:1;
 }
 if(arx_guardian_install_plan_key_seen(r->owner,key)!=0)return 1;
 memcpy(r->key,key,64);memcpy(r->request_hash,digest,32);r->request_size=n;
 r->plan=arx_guardian_install_plan_begin(r->owner,request,n,key);
 if(!r->plan){
  /* Only the SAME original owner's actually assigned field may retain a
   * partially reserved attempt. NULL return is never NoChild. */
  r->plan=r->owner->plan;r->state=FAILED;return 1;
 }
 r->observed_plan=0;r->state=COMPILING;return 0;
}
/* Borrow DATA directly from the SAME current compiler workspace. No artifact
 * copy/archive, path selector, current-plan substitution or plan registration. */
static const unsigned char *plan_pf(const struct arx_guardian_apply_plan *plan,
 const unsigned char id[32],size_t *size,unsigned char hash[32])
{
 struct arx_guardian_preapply_binding binding;size_t n=0;
 *size=0;
 if(!plan||arx_guardian_apply_plan_binding(plan,&binding)||memcmp(binding.plan_id,id,32))return NULL;
 const unsigned char *frame=arx_guardian_apply_plan_compiler(plan,&n);
 if(!frame||n<24||n>ARX_GUARDIAN_COMPILER_OUTPUT_MAX||memcmp(frame,"ARXCB01\n",8))return NULL;
 uint32_t policy=length32(frame+8),facts=length32(frame+12),pf=length32(frame+16),review=length32(frame+20);
 if(!policy||policy>256U*1024U||!facts||facts>64U*1024U||!pf||pf>1024U*1024U||
  !review||review>2048U*1024U||n!=24U+(size_t)policy+facts+pf+review||
  !nonzero(binding.pf_hash,32)||arx_guardian_apply_plan_current(plan))return NULL;
 *size=pf;memcpy(hash,binding.pf_hash,32);return frame+24U+policy+facts;
}
static int begin_response(struct arx_guardian_run *r)
{
 uint64_t now;
 /* Internal dispatch can take longer than the socket write allowance. Start
  * the response window once its bytes and original ownership are ready. */
 /* Only the new authenticated source transfer needs repeated selected
  * material reads. This fixed window never renews and is pre-activation. */
 uint64_t window=!memcmp(r->response,"ARXGV02\n",8)?10*SECOND:2*SECOND;
 if(clock_now(r,&now)||now>UINT64_MAX-window)return -1;
 r->deadline=now+window;r->sent=0;r->connection=SENDING;return 0;
}
static int artifact_response(struct arx_guardian_run *r)
{
 memset(r->response,0,RESPONSE2);memcpy(r->response,"ARXGA01\n",8);r->response[8]=1;
 if(r->state==READY&&r->plan){
  struct arx_guardian_preapply_binding binding;
  if(arx_guardian_apply_plan_binding(r->plan,&binding)){r->response[8]=3;r->state=FAILED;}
  else if(!memcmp(binding.plan_id,r->buffer+88,32)){
   size_t size;unsigned char hash[32];
   const unsigned char *data=plan_pf(r->plan,r->buffer+88,&size,hash);
   if(!data){r->response[8]=3;r->state=FAILED;}
   else{
    r->artifact_plan=r->plan;r->artifact=data;r->artifact_size=size;
    r->response[8]=0;memcpy(r->response+16,binding.plan_id,32);memcpy(r->response+48,hash,32);
    for(unsigned i=0;i<4;i++)r->response[83-i]=(unsigned char)(size>>(8*i));
   }
  }
 }
 return begin_response(r);
}
static int time_response(struct arx_guardian_run *r)
{
 memset(r->response,0,RESPONSE2);memcpy(r->response,"ARXGT01\n",8);r->response[8]=1;
 if(r->state==READY&&r->plan){
  struct arx_guardian_preapply_binding binding;struct arx_guardian_realtime created;
  if(arx_guardian_apply_plan_binding(r->plan,&binding)){r->response[8]=3;r->state=FAILED;}
  else if(!memcmp(binding.plan_id,r->buffer+88,32)){
   if(arx_guardian_apply_plan_time(r->plan,&created)){r->response[8]=3;r->state=FAILED;}
   else{
    r->response[8]=0;memcpy(r->response+16,binding.plan_id,32);
    put64(r->response+48,created.seconds);put64(r->response+64,created.seconds+300);
    for(unsigned i=0;i<4;i++){
     r->response[59-i]=(unsigned char)(created.nanoseconds>>(8*i));
     r->response[75-i]=(unsigned char)(created.nanoseconds>>(8*i));
    }
   }
  }
 }
 return begin_response(r);
}
/* Encode only freshly corroborated DATA. Caller owns the same plan borrow
 * until known peer closure; the frozen header also survives scratch reuse. */
static int view_header(int sources,const struct arx_guardian_apply_plan *p,const unsigned char id[32],unsigned char out[VIEW_HEADER],size_t *size)
{
 struct arx_guardian_plan_view v;*size=0;
 if(arx_guardian_apply_plan_view(p,&v)||memcmp(v.binding.plan_id,id,32))return -1;
 memset(out,0,VIEW_HEADER);memcpy(out,sources?"ARXGV02\n":"ARXGV01\n",8);
 if(sources)v.lengths[3]=v.confirmed_facts;
 memcpy(out+16,v.binding.plan_id,32);memcpy(out+48,v.binding.epoch,32);put64(out+80,v.binding.sequence);
 memcpy(out+88,v.binding.confirmed_revision,32);memcpy(out+120,v.binding.confirmed_bundle,32);
 memcpy(out+152,v.binding.candidate_revision,32);memcpy(out+184,v.binding.candidate_bundle,32);
 memcpy(out+216,v.binding.compiler_profile,64);memcpy(out+280,v.binding.native_binding,32);
 memcpy(out+312,v.binding.topology_binding,32);memcpy(out+344,v.binding.pf_hash,32);
 memcpy(out+376,v.binding.expected_selector,32);
 memcpy(out+408,"observed-openbsd80-static-v1",28);
 put32(out+472,v.ticket);put32(out+476,v.count);
 for(unsigned i=0;i<4;i++){put32(out+480+4*i,v.lengths[i]);*size+=v.lengths[i];}
 return *size>ARX_GUARDIAN_PLAN_VIEW_MAX?-1:0;
}
static int view_response(struct arx_guardian_run *r)
{
 unsigned char header[VIEW_HEADER];size_t size;
 memset(r->response,0,VIEW_HEADER);memcpy(r->response,r->buffer[8]==12?"ARXGV02\n":"ARXGV01\n",8);r->response[8]=1;
 if(r->state==READY&&r->plan){
  struct arx_guardian_preapply_binding b;
  if(arx_guardian_apply_plan_binding(r->plan,&b)){r->response[8]=3;r->state=FAILED;}
  else if(!memcmp(b.plan_id,r->buffer+88,32)){
   if(view_header(r->buffer[8]==12,r->plan,r->buffer+88,header,&size)){r->response[8]=3;r->state=FAILED;}
   else{memcpy(r->response,header,VIEW_HEADER);r->artifact_plan=r->plan;r->artifact_size=size;}
  }
 }
 return begin_response(r);
}
static int attempt_response(struct arx_guardian_run *r)
{
 struct arx_guardian_authority expected;unsigned phase;unsigned char id[32];
 const unsigned char *b=r->buffer;
 memcpy(expected.epoch,b+88,32);expected.sequence=length64(b+120);memcpy(expected.revision,b+128,32);
 int result=arx_guardian_install_attempt_state(r->owner,b+24,&expected,&phase,id);
 memset(r->response,0,VIEW_HEADER);memcpy(r->response,"ARXGK01\n",8);
 r->response[8]=result<0?3:result==1?1:0;
 if(!result){r->response[9]=(unsigned char)phase;memcpy(r->response+16,b+24,64);
  memcpy(r->response+80,expected.epoch,32);put64(r->response+112,expected.sequence);
  memcpy(r->response+120,expected.revision,32);memcpy(r->response+152,id,32);}
 return begin_response(r);
}
static int expiry_response(struct arx_guardian_run *r)
{
 struct arx_guardian_authority expected;int expired=0;const unsigned char *b=r->buffer;
 memcpy(expected.epoch,b+88,32);expected.sequence=length64(b+120);memcpy(expected.revision,b+128,32);
 int result=arx_guardian_install_plan_expired(r->owner,b+24,&expected,b+HEADER2,&expired);
 memset(r->response,0,VIEW_HEADER);memcpy(r->response,"ARXGE01\n",8);r->response[8]=result<0?3:result==1?1:0;
 if(!result){r->response[9]=(unsigned char)expired;memcpy(r->response+16,b+24,64);
  memcpy(r->response+80,expected.epoch,32);put64(r->response+112,expected.sequence);
  memcpy(r->response+120,expected.revision,32);memcpy(r->response+152,b+HEADER2,32);}
 return begin_response(r);
}
static int response(struct arx_guardian_run *r,unsigned result)
{
 struct arx_guardian_preapply_binding b;
 int v=version(r);
 if(v==2&&r->buffer[8]==5)return artifact_response(r);
 if(v==2&&r->buffer[8]==6)return time_response(r);
 if(v==2&&(r->buffer[8]==8||r->buffer[8]==12))return view_response(r);
 if(v==2&&r->buffer[8]==9)return attempt_response(r);
 if(v==2&&r->buffer[8]==10)return expiry_response(r);
 memset(r->response,0,RESPONSE2);memcpy(r->response,v==2?"ARXGS02\n":"ARXGS01\n",8);
 if(r->state==READY){if(!r->plan||arx_guardian_apply_plan_binding(r->plan,&b)){r->state=FAILED;}
  else{memcpy(r->response+16,b.plan_id,32);memcpy(r->response+48,b.epoch,32);put64(r->response+80,b.sequence);
   memcpy(r->response+88,b.candidate_revision,32);memcpy(r->response+120,b.candidate_bundle,32);
   put64(r->response+152,b.expires);put64(r->response+160,b.created);}}
 if(v==2){
  struct arx_guardian_authority current;
  if(result==3||arx_guardian_install_authority(r->owner,&current)){
   memset(r->response+16,0,RESPONSE2-16);result=3;r->state=FAILED;
  }else{
   memcpy(r->response+176,current.epoch,32);put64(r->response+208,current.sequence);memcpy(r->response+216,current.revision,32);
  }
 }
 r->response[8]=(unsigned char)result;
 r->response[9]=(unsigned char)r->state;/* byte10 stays0: PLAN/STATUS is DATA, never an activation receipt. */
 return begin_response(r);
}
/* Called only after the dispatcher has retired its original children.
 * Settlement already released the plan. A refused LAN handoff consumed
 * the right to open review but left the ready plan with the install owner.
 * Revoke and retire it before acknowledging another request. */
static int finish_dispatch(struct arx_guardian_run *r)
{
 if(r->activation.phase!=ARX_DISPATCH_IDLE||r->observed_plan||!r->plan)return -1;
 if(r->owner->plan){
  if(r->owner->plan!=r->plan)return -1;
  r->state=FAILED;
  if(plan_drain(r)!=1||r->owner->plan)return -1;
 }
 r->plan=NULL;r->state=IDLE;
 return 0;
}
int arx_guardian_run_step(struct arx_guardian_run *r)
{
 uint64_t now;ssize_t n;
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||!known(r))return -1;
 if(r->stopping){(void)arx_guardian_run_stop(r);return -1;}
 /* Return the review request acknowledgement first. Once its peer is known
  * closed, pause intent handling while the original guardian owns the change. */
 if(r->activation.phase!=ARX_DISPATCH_IDLE&&r->io.peer<0){
  int progressed=arx_guardian_dispatch_step(&r->activation);
  if(progressed<0)return fail(r);
  if(progressed)return 0;
  if(finish_dispatch(r))return fail(r);
 }

 if(arx_guardian_install_service_current(r->owner)||clock_now(r,&now))return fail(r);
 if(r->artifact_plan){
  /* A read cannot extend expiry. End its peer before the original drain can
   * release/zero/reuse the compiler workspace. Unknown close pins ownership. */
  if(r->plan!=r->artifact_plan||r->state!=READY||arx_guardian_apply_plan_current(r->artifact_plan)){
   if(close_peer(r))return fail(r);r->state=FAILED;
  }
 }
 if(!r->artifact_plan&&plan_pump(r))return fail(r);
 if(r->io.peer<0){int accepted=arx_guardian_run_io_accept(&r->io);
  if(accepted<0)return fail(r);if(!accepted)return 0;
  if(now>UINT64_MAX-2*SECOND)return fail(r);
  r->deadline=now+2*SECOND;r->received=0;r->wanted=HEADER;r->connection=RECEIVING;
 }
 if(now>=r->deadline){if(close_peer(r))return fail(r);r->connection=0;return 0;}
 if(r->connection==RECEIVING){
  size_t amount=r->received==r->wanted?1:r->wanted-r->received;if(amount>ARX_GUARDIAN_INTENT_IO_MAX)amount=ARX_GUARDIAN_INTENT_IO_MAX;
  n=arx_guardian_run_io_read(&r->io,r->buffer+r->received,amount);
  if(clock_now(r,&now))return fail(r);
  if(now>=r->deadline){if(close_peer(r))return fail(r);return 0;}
  if(n==-2)return 0;
  if(n<0||n>(ssize_t)amount){if(close_peer(r))return fail(r);return 0;}
  if(!n){if(r->received!=r->wanted||r->received<HEADER){if(close_peer(r))return fail(r);return 0;}
   if(arx_guardian_install_service_current(r->owner)||response(r,(unsigned)dispatch(r)))return fail(r);return 0;}
  if(r->received==r->wanted){if(close_peer(r))return fail(r);return 0;}
  r->received+=(size_t)n;
  if(r->received==HEADER){if(header_valid(r)){if(close_peer(r))return fail(r);return 0;}
   r->wanted=version(r)==2?HEADER2:HEADER+(size_t)length32(r->buffer+16);}
  if(version(r)==2&&r->received==HEADER2){if(header2_valid(r)){if(close_peer(r))return fail(r);return 0;}
   r->wanted=HEADER2+(size_t)length32(r->buffer+16);}
  return 0;
 }
 if(r->connection!=SENDING)return fail(r);
 /* Four bounded nonblocking writes avoid a fixed10ms sleep for every4KiB.
  * No new timer or deadline allowance; check the original deadline each time. */
 for(unsigned burst=0;burst<4;burst++){
 if(clock_now(r,&now))return fail(r);
 if(now>=r->deadline){if(close_peer(r))return fail(r);r->connection=0;return 0;}
 int sources=!memcmp(r->response,"ARXGV02\n",8);
 int artifact=!memcmp(r->response,"ARXGA01\n",8),view=sources||!memcmp(r->response,"ARXGV01\n",8);
 size_t header_size=view?VIEW_HEADER:(!memcmp(r->response,"ARXGK01\n",8)||!memcmp(r->response,"ARXGE01\n",8))?ATTEMPT_HEADER:
  (artifact||!memcmp(r->response,"ARXGT01\n",8))?ARTIFACT_HEADER:!memcmp(r->response,"ARXGS02\n",8)?RESPONSE2:RESPONSE;
 size_t response_size=header_size+r->artifact_size,amount=response_size-r->sent;
 const unsigned char *data=r->response;
 if(r->sent<header_size)data+=r->sent;
 else if(!r->artifact_plan)return fail(r);
 if(r->artifact_plan){
  if(view){
   unsigned char checked[VIEW_HEADER];size_t size;
   if(view_header(sources,r->artifact_plan,r->response+16,checked,&size)||size!=r->artifact_size||memcmp(checked,r->response,VIEW_HEADER)){
    if(close_peer(r))return fail(r);r->state=FAILED;return 0;
   }
   if(r->sent<header_size)amount=header_size-r->sent;
   else{
    size_t offset=r->sent-header_size;unsigned part=0;
    while(part<4&&offset>=length32(r->response+480+4*part)){offset-=length32(r->response+480+4*part);part++;}
    if(part==4)return fail(r);
    amount=length32(r->response+480+4*part)-offset;
    if(amount>ARX_GUARDIAN_INTENT_IO_MAX)amount=ARX_GUARDIAN_INTENT_IO_MAX;
    /* The received ID is no longer consulted. Reuse only the old request
     * payload scratch, not a second complete selected/compiler frame. */
    int got=sources&&part==3?arx_guardian_apply_plan_facts_read(r->artifact_plan,offset,r->buffer+HEADER2,amount):
     arx_guardian_apply_plan_view_read(r->artifact_plan,part,offset,r->buffer+HEADER2,amount);
    if(got!=(int)amount){
     if(close_peer(r))return fail(r);r->state=FAILED;return 0;
    }
    data=r->buffer+HEADER2;
   }
  }else{
  size_t size;unsigned char hash[32];
  const unsigned char *current=plan_pf(r->artifact_plan,r->response+16,&size,hash);
  if(!current||current!=r->artifact||size!=r->artifact_size||memcmp(hash,r->response+48,32)){
   if(close_peer(r))return fail(r);r->state=FAILED;return 0;
  }
  if(r->sent>=header_size)data=current+(r->sent-header_size);
  else amount=header_size-r->sent;
  }
 }
 if(amount>ARX_GUARDIAN_INTENT_IO_MAX)amount=ARX_GUARDIAN_INTENT_IO_MAX;
 if(clock_now(r,&now))return fail(r);
 if(now>=r->deadline){if(close_peer(r))return fail(r);r->connection=0;return 0;}
 n=arx_guardian_run_io_write(&r->io,data,amount);
 if(n==-2)return 0;
 if(n<=0||n>(ssize_t)amount){if(close_peer(r))return fail(r);return 0;}
 r->sent+=(size_t)n;
 if(r->sent==response_size){if(close_peer(r))return fail(r);r->connection=0;return 0;}
 }
 return 0;
}
int arx_guardian_run_stop(struct arx_guardian_run *r)
{
 if(!known(r))return -1;r->stopping=1;
 if(r->artifact_plan&&close_peer(r))return -1;
 if(r->activation.phase!=ARX_DISPATCH_IDLE){
  if(arx_guardian_dispatch_stop(&r->activation)!=0)return -1;
  if(r->owner->plan!=r->plan){r->plan=NULL;r->state=IDLE;r->observed_plan=0;}
 }

 /* The originally forked compiler can still hold inherited endpoint refs
  * until its own closefrom/exec. Revocation is immediate, but name removal
  * waits for actual original-child retirement, never an assumed exec. */
 if(plan_drain(r)!=1)return -1;
 return arx_guardian_run_io_stop(&r->io);
}
int arx_guardian_run_retired(struct arx_guardian_run *r)
{return !known(r)||!r->stopping||r->plan||r->activation.phase!=ARX_DISPATCH_IDLE||arx_guardian_run_io_retired(&r->io)?-1:0;}
