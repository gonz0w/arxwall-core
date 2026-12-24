/* SPDX-License-Identifier: BSD-3-Clause */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD amd64 source validation only
#endif
/* Actual install + actual V2 store consumer composition. Reuse the store's
 * public literal/in-memory OS fixture; fake compiler/auth/observed-context
 * dependencies deliberately do NOT qualify those producers or native authority. */
#define main store_component_main
#define arx_guardian_initial_digest store_component_digest
#define arx_guardian_install_retention_current store_component_retention
#define arx_guardian_install_material_retired store_component_material_retired
#define arx_guardian_install_store_retired store_component_store_retired
#define arx_guardian_install_boot_store_current store_component_boot_store_current
#define arx_guardian_install_boot_loaded_current store_component_boot_loaded_current
#define arx_guardian_install_boot_entropy store_component_boot_entropy
#define arx_guardian_lan_confirmation_data store_component_confirmation
#define arx_guardian_compiler_attempt_current store_component_compiler_current
#define arx_guardian_compiler_attempt_output store_component_compiler_output
#include "store-v2-test.c"
#undef main
#undef arx_guardian_initial_digest
#undef arx_guardian_install_retention_current
#undef arx_guardian_install_material_retired
#undef arx_guardian_install_store_retired
#undef arx_guardian_install_boot_store_current
#undef arx_guardian_install_boot_loaded_current
#undef arx_guardian_install_boot_entropy
#undef arx_guardian_lan_confirmation_data
#undef arx_guardian_compiler_attempt_current
#undef arx_guardian_compiler_attempt_output
#include "../install.h"
#include "../preapply.h"
#include "../watchdog.h"
#include "../lan-platform.h"
#include "initial-install-labels.h"
#include "pending-install-labels.h"
#include <sha2.h>
/* This component has no run/peer. The real stream predicate is exercised by
 * run-artifact-test, not established by this intercepted leaf. */
static int stream_borrow;
int arx_guardian_run_plan_borrow_retired(const struct arx_guardian_apply_plan *p)
{CHECK(p);return stream_borrow?-1:0;}

static int period,automatic,pids,live_pid,waits,flushes,pf_version=1,ticket_next=50;
static int watchdog_reads,watchdog_read_fail,boot_watchdog_drift;
static int rule_fd[16000],rule_at[16000],rule_version[16000],rule_ticket[16000];
static struct literal *active_frame;
static const struct arx_guardian_apply_plan *accepted_plan;
static int grant_spent,grant_refuse,compiler_active,compiler_released,compiler_hang,context_drift,entropy_at;
static int compiler_failed,compiler_release_unknown;
static int utc_calls,utc_fail;
static uint64_t utc_seconds=100;
int arx_guardian_plan_realtime(struct arx_guardian_realtime *out)
{utc_calls++;if(utc_fail)return -1;out->seconds=utc_seconds;out->nanoseconds=123456789;return 0;}
static unsigned char actual_nonce[32];
struct arx_guardian_apply_grant {int marker;};
static struct arx_guardian_apply_grant grant;
static struct arx_guardian_compiler_attempt {int marker;} compiler_context;
struct arx_guardian_lan_owner {struct arx_guardian_activation *activation;int consumed;};
static struct arx_guardian_lan_owner actual_lan;
static int extra_node(const char *prefix)
{char n[65];CHECK(snprintf(n,sizeof(n),"%s-%d",prefix,nextfd)>0);return add(-1,n,0,NULL,0);}
static unsigned frame_count(void){return active_frame==initial()?35:37;}
static void owner_new(struct arx_guardian_install_owner *o)
{
 memset(o,0,sizeof(*o));for(unsigned i=0;i<ARX_INSTALL_FDS;i++)o->fd[i]=-1;
 for(unsigned i=0;i<4;i++)o->boot.directory.descriptors[i]=o->directory.descriptors[i]=-1;
 o->boot.pending.store=o->boot.pending.unresolved_file=o->authority.store=o->authority.unresolved_file=-1;
}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash k,const unsigned char *b,size_t n,unsigned char out[32])
{
 SHA2_CTX h;CHECK(b&&out&&n<=ARX_GUARDIAN_BASELINE_MAX);SHA256Init(&h);
 if(k==ARX_GUARDIAN_INITIAL_POLICY_HASH)SHA256Update(&h,(const unsigned char *)"arxwall-policy-v1\n",18);
 else CHECK(k==ARX_GUARDIAN_INITIAL_BUNDLE_HASH);
 SHA256Update(&h,b,n);SHA256Final(out,&h);return 0;
}
int arx_guardian_store_acquire(struct arx_guardian_store_owner *o)
{calls++;CHECK(o->phase==ARX_GUARDIAN_STORE_NEW&&o->descriptors[3]==-1);o->descriptors[3]=3;o->phase=ARX_GUARDIAN_STORE_OPEN;return 0;}
int arx_guardian_store_release(struct arx_guardian_store_owner *o)
{CHECK(o->phase==ARX_GUARDIAN_STORE_OPEN);if(arx_guardian_store_close(o->descriptors[3]))return -1;o->descriptors[3]=-1;o->phase=ARX_GUARDIAN_STORE_CLOSED;return 0;}
int arx_guardian_install_program(void){return open_node(extra_node("program"));}
int arx_guardian_install_program_same(int fd)
{
 (void)tag(fd);calls++;
 if(boot_watchdog_drift)automatic=1;
 return 0;
}
pid_t arx_guardian_install_birth(int input,int program)
{
 (void)tag(program);int n=tag(input);CHECK(!live_pid);
 struct literal *frames[]={initial(),candidate()};active_frame=NULL;
 for(unsigned i=0;i<2;i++){size_t at=24+(size_t)u32(frames[i]->bytes+8)+u32(frames[i]->bytes+12),size=u32(frames[i]->bytes+16);
  if(nodes[n].info.size==size&&!memcmp(nodes[n].bytes,frames[i]->bytes+at,size))active_frame=frames[i];}
 CHECK(active_frame);pids++;pf_version++;live_pid=1000+pids;return live_pid;
}
int arx_guardian_install_wait(pid_t pid,int *status){CHECK(live_pid==pid);live_pid=0;waits++;*status=0;return 1;}
int arx_guardian_install_signal(pid_t pid,int action){(void)pid;(void)action;CHECK(0);return -1;}
int arx_guardian_install_clock(uint64_t *out){*out=now/1000000;return 0;}
int arx_guardian_install_pause(void){CHECK(0);return -1;}
int arx_guardian_install_pf(void){CHECK(!live_pid);int fd=open_node(extra_node("pf"));rule_fd[fd]=1;return fd;}
int arx_guardian_install_running(int fd){CHECK(rule_fd[fd]);(void)tag(fd);return 0;}
int arx_guardian_install_states(int fd){CHECK(rule_fd[fd]&&!live_pid);flushes++;return 0;}
int arx_guardian_install_noanchors(int fd){CHECK(rule_fd[fd]);(void)tag(fd);return 0;}
int arx_guardian_install_rules(int fd,uint32_t *ticket,uint32_t *count)
{CHECK(rule_fd[fd]);rule_at[fd]=0;rule_version[fd]=pf_version;rule_ticket[fd]=++ticket_next;*ticket=(uint32_t)rule_ticket[fd];*count=frame_count();return 0;}
int arx_guardian_install_rule(int fd,uint32_t ticket,uint32_t expected,uint32_t *number,unsigned char *label)
{
 CHECK(rule_fd[fd]&&(int)ticket==rule_ticket[fd]);(void)tag(fd);
 if(rule_version[fd]!=pf_version)return -1;
 CHECK(expected==(uint32_t)rule_at[fd]);if(expected==frame_count())return 0;
 *number=expected;memcpy(label,active_frame==initial()?expected_labels[expected]:candidate_labels[expected],64);rule_at[fd]++;return 1;
}
int arx_guardian_install_end(int fd,uint32_t ticket)
{CHECK(rule_fd[fd]&&(int)ticket==rule_ticket[fd]);(void)tag(fd);return 0;}
int arx_guardian_install_entropy(unsigned char out[32])
{memset(out,(unsigned char)(0xc0+(++entropy_at)),32);return 0;}
int arx_guardian_install_context_capture(int fd,uint32_t ticket,uint32_t count,struct arx_guardian_install_context *out)
{CHECK(rule_fd[fd]&&(int)ticket==rule_ticket[fd]&&count==frame_count());(void)tag(fd);memset(out->native,0x90+context_drift,32);memset(out->topology,0x91,32);return 0;}
int arx_guardian_install_observed_capture(struct arx_guardian_install_owner *owner,int fd,uint32_t ticket,uint32_t count,unsigned char *snapshot,size_t cap,size_t *amount,struct arx_guardian_install_context *out)
{
 CHECK(owner!=NULL&&((snapshot&&cap==65536)||(!snapshot&&!cap)));
 if(amount)*amount=0;
 if(arx_guardian_install_context_capture(fd,ticket,count,out))return -1;
 /* Intercepted DATA only. The production kernel collector is not qualified by
  * this fixture. Keep generated request ownership/readback observable. */
 if(snapshot){memcpy(snapshot,"{}",2);if(amount)*amount=2;}
 return 0;
}
int arx_guardian_compiler_attempt_begin(const unsigned char *request,size_t n,const struct arx_guardian_compiler_attempt **out)
{
 struct literal *l=compiler_selected?initial():candidate();size_t a=u32(l->bytes+8),b=u32(l->bytes+12);
 CHECK(!compiler_active);
 if(!memcmp(request,"ARXCQ02\n",8)){
  size_t old_policy=u32(active_frame->bytes+8),old_facts=u32(active_frame->bytes+12);
  CHECK(n==20+a+old_facts+2&&u32(request+8)==a&&u32(request+12)==old_facts&&u32(request+16)==2&&
   !memcmp(request+20,l->bytes+24,a)&&!memcmp(request+20+a,active_frame->bytes+24+old_policy,old_facts)&&
   !memcmp(request+20+a+old_facts,"{}",2));
 }else CHECK(n==16+a+b&&!memcmp(request,"ARXCQ01\n",8)&&!memcmp(request+16,l->bytes+24,a+b));
 compiler_active=1;compiler_released=0;*out=&compiler_context;return 0;
}
int arx_guardian_compiler_attempt_step(const struct arx_guardian_compiler_attempt *p)
{CHECK(p==&compiler_context&&compiler_active);return compiler_hang?0:compiler_failed?-1:1;}
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *p)
{return p==&compiler_context&&compiler_active&&!compiler_released?0:-1;}
const unsigned char *arx_guardian_compiler_attempt_output(const struct arx_guardian_compiler_attempt *p,size_t *n)
{if(arx_guardian_compiler_attempt_current(p)){*n=0;return NULL;}struct literal *l=compiler_selected?initial():candidate();*n=l->size;return l->bytes;}
int arx_guardian_compiler_attempt_release(const struct arx_guardian_compiler_attempt *p)
{CHECK(!arx_guardian_compiler_attempt_current(p));if(compiler_release_unknown)return -1;compiler_released=1;compiler_active=0;return 0;}
int arx_guardian_preapply_plan_retired(const struct arx_guardian_apply_plan *p)
{CHECK(p==accepted_plan);return 0;}
int arx_guardian_preapply_grant_consume(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p)
{CHECK(g==&grant&&p==accepted_plan);if(grant_refuse||grant_spent||arx_guardian_apply_plan_current(p))return -1;grant_spent=1;return 0;}
int arx_guardian_preapply_grant_action(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char out[32])
{CHECK(g==&grant&&p==accepted_plan&&grant_spent);memset(out,0x72,32);return 0;}
int arx_guardian_preapply_grant_operation(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char out[32])
{CHECK(g==&grant&&p==accepted_plan&&grant_spent);memset(out,0x73,32);return 0;}
struct arx_guardian_verifier_job *arx_guardian_preapply_grant_job(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p)
{CHECK(g==&grant&&p==accepted_plan&&grant_spent);return (void *)&grant;}
static int profile(struct arx_guardian_lan_profile *p)
{memset(p,0,sizeof(*p));p->family=4;p->address[0]=192;p->address[2]=2;p->address[3]=1;p->port=443;p->ifindex=2;memcpy(p->interface,"em1",4);p->rule_count=frame_count();p->management_count=1;p->management_rules[0]=28;return 0;}
int arx_guardian_lan_plan_review(const struct arx_guardian_apply_plan *p,int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{CHECK(p==accepted_plan&&rule_fd[fd]&&(int)ticket==rule_ticket[fd]&&count==frame_count()&&labels);return profile(out);}
int arx_guardian_lan_plan_candidate(struct arx_guardian_activation *a,int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{CHECK(a&&rule_fd[fd]&&(int)ticket==rule_ticket[fd]&&count==frame_count()&&labels);return profile(out);}
int arx_guardian_lan_ingress(int fd,uint32_t ticket,int accepted,const struct arx_guardian_lan_profile *p)
{CHECK(rule_fd[fd]&&(int)ticket==rule_ticket[fd]&&p->ifindex==2);return accepted==88?0:-1;}
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *a){CHECK(a);return 0;}
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *l,struct arx_guardian_activation *a)
{if(l!=&actual_lan||l->activation!=a||l->consumed)return -1;l->consumed=1;return 0;}
static void be64(unsigned char *p,uint64_t n){for(unsigned i=0;i<8;i++)p[7-i]=(unsigned char)(n>>(8*i));}
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *l,const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_confirmation_data *out)
{
 CHECK(l==&actual_lan&&l->consumed&&arx_guardian_activation_pending(l->activation)==p);
 struct arx_guardian_v2_apply_binding b;struct arx_guardian_v2_selection s;CHECK(!arx_guardian_v2_pending_binding(p,&b)&&!arx_guardian_v2_pending_selected(p,&s));
 memset(out,0,sizeof(*out));memcpy(out->nonce,actual_nonce,32);unsigned char *w=out->bootstrap;
 memcpy(w,"ARXVL02\n",8);memcpy(w+8,actual_nonce,32);memcpy(w+40,s.epoch,32);memcpy(w+72,b.job,32);memcpy(w+104,b.request_id,32);
 memcpy(w+136,s.manifest+544+176,64);memcpy(w+200,b.commit,32);memcpy(w+232,verifier()->bytes+40,32);memcpy(w+264,s.manifest+544+240,64);
 be64(w+328,s.sequence);memcpy(w+424,verifier()->bytes,104);memcpy(out->result,"ARXVA02\n",8);memcpy(out->result+8,actual_nonce,32);out->result[40]=2;return 0;
}
int arx_guardian_period_read(int *out)
{if(++watchdog_reads==watchdog_read_fail)return -1;*out=period;return 0;}
int arx_guardian_auto_read(int *out)
{if(++watchdog_reads==watchdog_read_fail)return -1;*out=automatic;return 0;}
int arx_guardian_period_write(int n){period=n;return 0;}
int arx_guardian_auto_write(int n){automatic=n;return 0;}
/* Unreached V1 dependencies are refusals, never a positive V2 fallback. */
int arx_guardian_boot_prepare_enrolled(struct arx_guardian_boot_owner *o,struct arx_guardian_recovery_intent *i,unsigned char *b){(void)o;(void)i;(void)b;CHECK(0);return -1;}
int arx_guardian_store_name(int f,enum arx_guardian_store_slot s,struct arx_guardian_store_metadata *m){(void)f;(void)s;(void)m;CHECK(0);return -1;}
int arx_guardian_store_armed_missing(int f){(void)f;CHECK(0);return -1;}
int arx_guardian_store_open(int f,enum arx_guardian_store_slot s){(void)f;(void)s;CHECK(0);return -1;}
ssize_t arx_guardian_store_bytes(int f,unsigned char *b,size_t n){(void)f;(void)b;(void)n;CHECK(0);return -1;}
int arx_guardian_initial_absent(int f,enum arx_guardian_store_slot s){(void)f;(void)s;CHECK(0);return -1;}
int arx_guardian_initial_open(int f,enum arx_guardian_store_slot s){(void)f;(void)s;CHECK(0);return -1;}
int arx_guardian_install_stage(int f,enum arx_guardian_store_slot s){(void)f;(void)s;CHECK(0);return -1;}
int arx_guardian_commit_open(int f){(void)f;CHECK(0);return -1;}
ssize_t arx_guardian_commit_bytes(int f,const unsigned char *b,size_t n){(void)f;(void)b;(void)n;CHECK(0);return -1;}
int arx_guardian_commit_publish(int f){(void)f;CHECK(0);return -1;}
int arx_guardian_compiler_current(void){CHECK(0);return -1;}
const unsigned char *arx_guardian_compiler_output(size_t *n){(void)n;CHECK(0);return NULL;}
int arx_guardian_compiler_release(void){CHECK(0);return -1;}
int arx_guardian_lan_plan(int f,uint32_t t,uint32_t n,const unsigned char (*l)[64],struct arx_guardian_lan_profile *p)
{(void)f;(void)t;(void)n;(void)l;(void)p;CHECK(0);return -1;}
int arx_guardian_commission_admission(void){return -1;}
ssize_t arx_guardian_initial_input(unsigned char *b,size_t n){(void)b;(void)n;CHECK(0);return -1;}
static const struct arx_guardian_apply_plan *plan_begin(struct arx_guardian_install_owner *o,unsigned keychar)
{
 struct literal *l=compiler_selected?initial():candidate();unsigned a=u32(l->bytes+8);
 unsigned char key[64];memset(key,(int)keychar,64);grant_spent=0;
 struct arx_guardian_authority expected;const struct arx_guardian_apply_plan *p=NULL;
 CHECK(!arx_guardian_install_authority(o,&expected));
 if(arx_guardian_install_plan_observed_begin_at(o,l->bytes+24,a,key,&expected,&p))return NULL;
 return accepted_plan=p;
}
static void complete(struct arx_guardian_install_owner *o,unsigned keychar,int recovered_result)
{
 const struct arx_guardian_apply_plan *plan=plan_begin(o,keychar);CHECK(plan);
 CHECK(arx_guardian_install_plan_step(plan)==1);struct arx_guardian_preapply_binding binding;
 CHECK(!arx_guardian_apply_plan_binding(plan,&binding)&&binding.protocol_version==2);
 if(keychar=='1'&&!compiler_selected) {
  /* Independent expected DATA: initial B checkpoint uses the fixture's first
   * c1 entropy sample, then the exact bounded request/context wire contract.
   * This changed source expectation has not been executed on OpenBSD. */
  unsigned char expected[32];decodehex("5603123b6c4c0494cdf4d813f7a68cb0183554d490ea2338379ddfc7ac2dd376",expected);
  CHECK(!memcmp(binding.normalized_request,expected,32));
  decodehex("b018c8b5755e1ce992800b94fdbcf34fa1d7a0beb18096aabaa42d1bedcacaca",expected);
  CHECK(!memcmp(binding.key_digest,expected,32));
 }
 int before=writes;const struct arx_guardian_prepared_job *p=arx_guardian_install_prepare_authorized(o,&grant);
 CHECK(p&&grant_spent&&writes>before&&compiler_released&&o->phase==ARX_GUARDIAN_INSTALL_PREPARED);
 int after=writes;CHECK(arx_guardian_install_prepare_authorized(o,&grant)==NULL&&writes==after);
 struct arx_guardian_watchdog *w=calloc(1,sizeof(*w));CHECK(w);
 const struct arx_guardian_activation_prearm *prearm=arx_guardian_activation_prepare(p,w);CHECK(prearm);
 CHECK(!arx_guardian_watchdog_arm(w,10,20));struct arx_guardian_activation *a=arx_guardian_activation_begin(prearm);CHECK(a);
 struct arx_guardian_activation_binding live;CHECK(!arx_guardian_activation_binding(a,&live)&&live.protocol_version==2&&
  live.armed_sequence==binding.sequence+1&&arx_guardian_activation_verifier_job(a)==(void *)&grant);
 if(recovered_result){unsigned char commit[32];memset(commit,0xb0,32);now=w->admission_deadline;
  CHECK(arx_guardian_activation_binding(a,&live)==-1&&w->phase==ARX_GUARDIAN_RECOVERING);
  CHECK(!arx_guardian_activation_recover(p,commit));}
 else{memset(actual_nonce,(int)keychar+0x40,32);actual_lan=(struct arx_guardian_lan_owner){a,0};
  CHECK(!arx_guardian_activation_confirm(a,&actual_lan)&&actual_lan.consumed);}
 CHECK(w->phase==ARX_GUARDIAN_RELEASED&&!period&&!automatic);
 CHECK(!arx_guardian_activation_release(a)&&!arx_guardian_install_current(o)&&o->plan==NULL);
 struct arx_guardian_v2_selection selected;CHECK(!arx_guardian_v2_selected(o->v2,&selected)&&
  selected.kind=='T'&&selected.sequence==binding.sequence+2);
 struct arx_guardian_authority expected;unsigned phase;unsigned char id[32],key[64];
 memset(key,(int)keychar,sizeof(key));memcpy(expected.epoch,binding.epoch,32);
 expected.sequence=binding.sequence;memcpy(expected.revision,binding.confirmed_revision,32);
 CHECK(!arx_guardian_install_attempt_state(o,key,&expected,&phase,id)&&
  phase==(recovered_result?6U:5U)&&!memcmp(id,binding.plan_id,32));
}
int main(int argc,char **argv)
{
 CHECK(argc==2);const char *mode=argv[1];load();setup();struct arx_guardian_install_owner o;owner_new(&o);
 if(!strcmp(mode,"closed")){closed_gate=1;CHECK(arx_guardian_install_boot_v2(&o)==-1&&!calls&&!watchdog_reads);
  CHECK(arx_guardian_install_plan_begin(NULL,NULL,0,NULL)==NULL&&!calls);
  struct arx_guardian_authority a;const struct arx_guardian_apply_plan *p=(void *)&o;
  CHECK(arx_guardian_install_authority(NULL,&a)==-1&&!calls);
  CHECK(arx_guardian_install_plan_begin_at(NULL,NULL,0,NULL,&a,&p)==-1&&p==NULL&&!calls);
  CHECK(arx_guardian_install_plan_step(NULL)==-1&&!calls);
  CHECK(arx_guardian_install_prepare_authorized(NULL,NULL)==NULL&&!calls);return 0;}
 if(!strcmp(mode,"boot-watchdog-active")||!strcmp(mode,"boot-watchdog-auto")||
    !strcmp(mode,"boot-watchdog-unreadable")||!strcmp(mode,"boot-watchdog-auto-unreadable")){
  period=!strcmp(mode,"boot-watchdog-active")?10:0;
  automatic=!strcmp(mode,"boot-watchdog-auto");
  if(!strcmp(mode,"boot-watchdog-unreadable"))watchdog_read_fail=1;
  if(!strcmp(mode,"boot-watchdog-auto-unreadable"))watchdog_read_fail=2;
  CHECK(arx_guardian_install_boot_v2(&o)==-1&&watchdog_reads&&!calls&&!pids&&!flushes&&!writes);
  CHECK(o.phase==ARX_GUARDIAN_INSTALL_NEW&&o.directory.descriptors[3]==-1);
  return 0;
 }
 if(!strcmp(mode,"boot-watchdog-drift")){
  boot_watchdog_drift=1;
  CHECK(arx_guardian_install_boot_v2(&o)==-1&&watchdog_reads>=4&&automatic);
  CHECK(!pids&&!flushes&&!writes&&o.phase==ARX_GUARDIAN_INSTALL_UNSAFE);
  return 0;
 }
 if(!strcmp(mode,"begin-unknown")){close_fail=1;CHECK(arx_guardian_install_boot_v2(&o)==-1&&o.v2&&
   o.phase==ARX_GUARDIAN_INSTALL_UNSAFE&&o.directory.phase==ARX_GUARDIAN_STORE_OPEN);
  int before=calls;CHECK(arx_guardian_install_release(&o)==-1&&calls==before);return 0;}
 CHECK(!arx_guardian_install_boot_v2(&o)&&pids==1&&waits==1&&flushes==1&&!arx_guardian_install_current(&o));
 int boot_writes=writes;
 if(!strcmp(mode,"plan-expiry")) {
  struct arx_guardian_authority expected;CHECK(!arx_guardian_install_authority(&o,&expected));
  const struct arx_guardian_apply_plan *p=plan_begin(&o,'1');CHECK(p&&arx_guardian_install_plan_step(p)==1);
  struct arx_guardian_preapply_binding b;CHECK(!arx_guardian_apply_plan_binding(p,&b));
  unsigned char key[64];memset(key,'1',64);int expired=99;
  struct arx_guardian_install_owner copy=o;
  CHECK(arx_guardian_install_plan_expired(&copy,key,&expected,b.plan_id,&expired)==-1&&!expired);
  struct arx_guardian_authority wrong=expected;wrong.sequence++;
  CHECK(arx_guardian_install_plan_expired(&o,key,&wrong,b.plan_id,&expired)==1&&!expired);
  unsigned char id[32];memcpy(id,b.plan_id,32);id[0]^=1;
  CHECK(arx_guardian_install_plan_expired(&o,key,&expected,id,&expired)==1&&!expired);
  memset(key,'2',64);CHECK(arx_guardian_install_plan_expired(&o,key,&expected,b.plan_id,&expired)==1&&!expired);memset(key,'1',64);
  now=b.expires-1;CHECK(!arx_guardian_install_plan_expired(&o,key,&expected,b.plan_id,&expired)&&!expired);
  now=b.expires;CHECK(!arx_guardian_install_plan_expired(&o,key,&expected,b.plan_id,&expired)&&expired);
  now--;CHECK(arx_guardian_install_plan_expired(&o,key,&expected,b.plan_id,&expired)==-1&&!expired);
  now=b.expires+1;CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1);
  CHECK(!arx_guardian_install_plan_expired(&o,key,&expected,b.plan_id,&expired)&&expired&&o.plan==NULL);
 }
 else if(!strcmp(mode,"attempt-state")) {
  struct arx_guardian_authority expected,changed;unsigned phase;unsigned char id[32],key[64];memset(key,'1',64);
  CHECK(!arx_guardian_install_authority(&o,&expected));
  CHECK(arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)==1&&!phase&&!memcmp(id,(unsigned char[32]){0},32));
  const struct arx_guardian_apply_plan *p=plan_begin(&o,'1');CHECK(p);
  CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==1);
  CHECK(arx_guardian_install_plan_step(p)==1);
  struct arx_guardian_preapply_binding binding;CHECK(!arx_guardian_apply_plan_binding(p,&binding));
  CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==2&&!memcmp(id,binding.plan_id,32));
  changed=expected;changed.sequence++;
  CHECK(arx_guardian_install_attempt_state(&o,key,&changed,&phase,id)==1&&!phase);
  CHECK(!arx_guardian_install_plan_stop(&o,p));
  CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==4);
  CHECK(arx_guardian_install_plan_retire(p)==1&&o.plan==NULL);
  stream_borrow=1;CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==4);
  stream_borrow=0;CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==3);
  /* Withdrawal releases the slot, never the original key or a grant. */
  CHECK(arx_guardian_install_plan_key_seen(&o,key)==1&&!plan_begin(&o,'1')&&!o.plan&&!compiler_active);
  const struct arx_guardian_apply_plan *first=p;
  p=plan_begin(&o,'2');CHECK(p&&p!=first&&arx_guardian_install_plan_step(p)==1);
  /* The intercepted retirement query must refer to the first plan even
   * while the second plan occupies the live slot. */
  accepted_plan=first;
  CHECK(!arx_guardian_install_attempt_state(&o,key,&expected,&phase,id)&&phase==3);
  accepted_plan=p;
  CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1&&!o.plan);
  CHECK(!grant_spent&&writes==boot_writes&&flushes==1&&pids==1&&!period);
  struct arx_guardian_install_owner copy=o;
  CHECK(arx_guardian_install_attempt_state(&copy,key,&expected,&phase,id)==-1&&!phase);
 }
 else if(!strcmp(mode,"plan-view")) {
  const struct arx_guardian_apply_plan *p=plan_begin(&o,'1');CHECK(p&&arx_guardian_install_plan_step(p)==1);
  struct arx_guardian_plan_view view;CHECK(!arx_guardian_apply_plan_view(p,&view));
  struct literal *before=initial(),*next=candidate();
  CHECK(view.lengths[0]==u32(before->bytes+8)&&view.lengths[1]==u32(next->bytes+8)&&
   view.lengths[2]==u32(next->bytes+12)&&view.lengths[3]==u32(next->bytes+20));
  unsigned char chunk[4096];
  for(unsigned part=0;part<4;part++){
   const unsigned char *source=part==0?before->bytes+24:next->bytes+24;
   if(part>=2)source+=u32(next->bytes+8);
   if(part==3)source+=(size_t)u32(next->bytes+12)+u32(next->bytes+16);
   for(size_t at=0;at<view.lengths[part];){size_t n=view.lengths[part]-at;if(n>sizeof(chunk))n=sizeof(chunk);
    CHECK(arx_guardian_apply_plan_view_read(p,part,at,chunk,n)==(int)n&&!memcmp(chunk,source+at,n));at+=n;}
  }
  CHECK(arx_guardian_apply_plan_view_read(p,4,0,chunk,1)==-1);
  CHECK(view.confirmed_facts==u32(before->bytes+12));
  CHECK(arx_guardian_apply_plan_facts_read(p,0,chunk,view.confirmed_facts)==(int)view.confirmed_facts&&
   !memcmp(chunk,before->bytes+24+view.lengths[0],view.confirmed_facts));
  CHECK(arx_guardian_apply_plan_facts_read(p,view.confirmed_facts,chunk,1)==-1);
  now+=UINT64_C(300000000000);CHECK(arx_guardian_apply_plan_view(p,&view)==-1);
  CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1);
 }
 else if(!strcmp(mode,"plan-time-failed")) {
  utc_fail=1;int entropy_before=entropy_at,pids_before=pids;unsigned char key[64];memset(key,'1',64);
  CHECK(plan_begin(&o,'1')==NULL&&utc_calls==1&&o.plan==NULL&&!compiler_active&&
   entropy_at==entropy_before&&pids==pids_before&&writes==boot_writes&&!arx_guardian_install_plan_key_seen(&o,key));
 }
 else if(!strcmp(mode,"plan-time")) {
  const struct arx_guardian_apply_plan *p=plan_begin(&o,'1');CHECK(p&&utc_calls==1&&arx_guardian_install_plan_step(p)==1);
  struct arx_guardian_realtime stored;
  CHECK(!arx_guardian_apply_plan_time(p,&stored)&&stored.seconds==100&&stored.nanoseconds==123456789);
  utc_seconds=0;
  CHECK(!arx_guardian_apply_plan_time(p,&stored)&&stored.seconds==100&&utc_calls==1);
  now+=UINT64_C(300000000000);memset(&stored,0xff,sizeof(stored));
  CHECK(arx_guardian_apply_plan_time(p,&stored)==-1&&!stored.seconds&&!stored.nanoseconds&&utc_calls==1);
  CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1);
 }
 else if(!strcmp(mode,"authority-plan-at")) {
  /* Authored UNRUN: actual root/store body, with only producer/OS leaves
   * intercepted. Stale reads must not reserve keys, entropy or children. */
  struct arx_guardian_authority original,observed,changed;
  int old_entropy=entropy_at,old_pids=pids;
  CHECK(!arx_guardian_install_authority(&o,&original)&&!original.sequence&&
   !memcmp(original.revision,o.v2_selection.revision,32)&&!memcmp(original.epoch,o.v2_selection.epoch,32)&&
   entropy_at==old_entropy&&pids==old_pids&&writes==boot_writes&&o.plan==NULL);
  struct arx_guardian_install_owner copy=o;int before=calls;
  memset(&observed,0xff,sizeof(observed));unsigned char zero[sizeof(observed)]={0};
  CHECK(arx_guardian_install_authority(&copy,&observed)==-1&&!memcmp(&observed,zero,sizeof(observed))&&calls==before);
  struct literal *l=candidate();unsigned a=u32(l->bytes+8),b=u32(l->bytes+12);
  unsigned char request[12000],key[64];memcpy(request,"ARXCQ01\n",8);memset(key,'1',64);
  for(unsigned i=0;i<4;i++){request[11-i]=(unsigned char)(a>>(8*i));request[15-i]=(unsigned char)(b>>(8*i));}
  memcpy(request+16,l->bytes+24,a+b);
  for(unsigned i=0;i<3;i++){
   changed=original;if(i==0)changed.epoch[0]^=1;else if(i==1)changed.sequence++;else changed.revision[0]^=1;
   const struct arx_guardian_apply_plan *p=(void *)&o;
   CHECK(arx_guardian_install_plan_begin_at(&o,request,16+(size_t)a+b,key,&changed,&p)==1&&p==NULL&&
    o.plan==NULL&&!arx_guardian_install_plan_key_seen(&o,key)&&!compiler_active&&
    entropy_at==old_entropy&&pids==old_pids&&writes==boot_writes);
  }
  const struct arx_guardian_apply_plan *p=NULL;
  CHECK(!arx_guardian_install_plan_begin_at(&o,request,16+(size_t)a+b,key,&original,&p)&&p&&o.plan==p);
  accepted_plan=p;CHECK(arx_guardian_install_plan_step(p)==1);
  struct arx_guardian_preapply_binding binding;CHECK(!arx_guardian_apply_plan_binding(p,&binding));
  CHECK(!arx_guardian_install_authority(&o,&observed)&&observed.sequence==original.sequence&&
   !memcmp(observed.epoch,original.epoch,32)&&!memcmp(observed.revision,original.revision,32)&&
   memcmp(observed.revision,binding.candidate_revision,32));
  CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1&&o.plan==NULL);
  old_entropy=entropy_at;old_pids=pids;p=(void *)&o;
  CHECK(arx_guardian_install_plan_begin_at(&o,request,16+(size_t)a+b,key,&original,&p)==-1&&p==NULL&&
   arx_guardian_install_plan_key_seen(&o,key)==1&&entropy_at==old_entropy&&pids==old_pids&&writes==boot_writes);
 }
 else if(!strcmp(mode,"declared-preview-only")) {
  struct literal *l=candidate();unsigned a=u32(l->bytes+8),b=u32(l->bytes+12);
  unsigned char request[12000],key[64];memcpy(request,"ARXCQ01\n",8);memset(key,'1',64);
  for(unsigned i=0;i<4;i++){request[11-i]=(unsigned char)(a>>(8*i));request[15-i]=(unsigned char)(b>>(8*i));}
  memcpy(request+16,l->bytes+24,a+b);
  accepted_plan=arx_guardian_install_plan_begin(&o,request,16+(size_t)a+b,key);
  CHECK(accepted_plan&&arx_guardian_install_plan_step(accepted_plan)==1);
  CHECK(arx_guardian_install_prepare_authorized(&o,&grant)==NULL&&!grant_spent&&writes==boot_writes&&o.prepared==NULL);
  CHECK(!arx_guardian_install_plan_stop(&o,accepted_plan)&&arx_guardian_install_plan_retire(accepted_plan)==1);
 }
 else if(!strcmp(mode,"service-copy")) {
  CHECK(!arx_guardian_install_service_current(&o));
  struct arx_guardian_install_owner copy=o;unsigned char key[64];memset(key,'1',64);int before=calls;
  CHECK(arx_guardian_install_service_current(&copy)==-1&&arx_guardian_install_plan_key_seen(&copy,key)==-1&&calls==before);
 }
 else if(!strcmp(mode,"spent-key")) {
  unsigned char key[64],next[64];memset(key,'1',64);memset(next,'2',64);
  CHECK(!arx_guardian_install_plan_key_seen(&o,key));
  const struct arx_guardian_apply_plan *p=plan_begin(&o,'1');CHECK(p&&arx_guardian_install_plan_key_seen(&o,key)==1);
  CHECK(!arx_guardian_install_plan_stop(&o,p)&&arx_guardian_install_plan_retire(p)==1&&o.plan==NULL&&compiler_released);
  int before=calls,old_entropy=entropy_at,old_pids=pids;
  CHECK(arx_guardian_install_plan_key_seen(&o,key)==1&&!arx_guardian_install_plan_key_seen(&o,next)&&calls==before);
  CHECK(plan_begin(&o,'1')==NULL&&entropy_at==old_entropy&&pids==old_pids&&o.plan==NULL);
 }
 else if(!strcmp(mode,"two-cf")){complete(&o,'1',0);compiler_selected=1;complete(&o,'2',0);CHECK(pids==3&&waits==3&&flushes==3);}
 else if(!strcmp(mode,"cf-rf")){complete(&o,'1',0);compiler_selected=1;complete(&o,'2',1);CHECK(pids==4&&waits==4&&flushes==4);}
 else if(!strcmp(mode,"rf-cf")){complete(&o,'1',1);complete(&o,'2',0);CHECK(pids==4&&waits==4&&flushes==4);}
 else if(!strcmp(mode,"bad-key")){CHECK(plan_begin(&o,'X')==NULL&&!compiler_active&&writes==boot_writes);}
 else {
  const struct arx_guardian_apply_plan *plan=plan_begin(&o,'1');CHECK(plan);
  struct arx_guardian_authority original;unsigned attempt_phase;unsigned char attempt_id[32],attempt_key[64];
  memset(attempt_key,'1',64);CHECK(!arx_guardian_install_authority(&o,&original));
  if(!strcmp(mode,"compiler-failed")||!strcmp(mode,"compiler-unknown")) {
   compiler_failed=1;compiler_release_unknown=!strcmp(mode,"compiler-unknown");
   CHECK(arx_guardian_install_plan_step(plan)==-1);
   if(compiler_release_unknown) {CHECK(arx_guardian_install_plan_retire(plan)==-1&&o.plan==plan&&compiler_active);
    CHECK(!arx_guardian_install_attempt_state(&o,attempt_key,&original,&attempt_phase,attempt_id)&&attempt_phase==4);
    int before=calls;CHECK(arx_guardian_install_release(&o)==-1&&calls==before);return 0;}
   CHECK(arx_guardian_install_plan_retire(plan)==1&&o.plan==NULL&&compiler_released);
   CHECK(!arx_guardian_install_attempt_state(&o,attempt_key,&original,&attempt_phase,attempt_id)&&attempt_phase==3);
   compiler_failed=0;
   complete(&o,'2',0);CHECK(!arx_guardian_install_release(&o));return 0;
  }
  if(!strcmp(mode,"compiler-pending")){compiler_hang=1;CHECK(!arx_guardian_install_plan_step(plan));
   CHECK(!arx_guardian_install_attempt_state(&o,attempt_key,&original,&attempt_phase,attempt_id)&&attempt_phase==1);
   int before=calls;CHECK(arx_guardian_install_release(&o)==-1&&calls==before&&o.plan==plan&&compiler_active);return 0;}
  CHECK(arx_guardian_install_plan_step(plan)==1);int before=writes;
  struct arx_guardian_preapply_binding original_binding;CHECK(!arx_guardian_apply_plan_binding(plan,&original_binding));
  if(!strcmp(mode,"prepared-clock-backward")) {
   const struct arx_guardian_prepared_job *p=arx_guardian_install_prepare_authorized(&o,&grant);CHECK(p);
   now=UINT64_C(2000000000);CHECK(!arx_guardian_install_preparation_current(p));
   now=UINT64_C(1500000000);CHECK(arx_guardian_install_preparation_current(p)==-1&&o.phase==ARX_GUARDIAN_INSTALL_UNSAFE);
   struct arx_guardian_watchdog w={0};CHECK(arx_guardian_activation_prepare(p,&w)==NULL&&!period&&pids==1);return 0;
  }
  if(!strcmp(mode,"grant-refused"))grant_refuse=1;
  else if(!strcmp(mode,"context-drift"))context_drift=1;
  else if(!strcmp(mode,"expired"))now+=UINT64_C(300000000000);
  else if(!strcmp(mode,"native-drift"))pf_version++;
  else if(!strcmp(mode,"short-write"))short_write=1;
  else CHECK(0);
  CHECK(arx_guardian_install_prepare_authorized(&o,&grant)==NULL);
  if(!strcmp(mode,"short-write")){
   CHECK(grant_spent&&writes>before&&o.phase==ARX_GUARDIAN_INSTALL_UNSAFE&&o.prepared);
   int result=arx_guardian_install_attempt_state(&o,attempt_key,&original,&attempt_phase,attempt_id);
   CHECK(result!=0||attempt_phase!=3);
   int expired=99;
   CHECK(arx_guardian_install_plan_expired(&o,attempt_key,&original,original_binding.plan_id,&expired)!=0&&!expired);
  }
  else CHECK(!grant_spent&&writes==before&&pids==1);
  return 0;
 }
 CHECK(!arx_guardian_install_release(&o)&&o.phase==ARX_GUARDIAN_INSTALL_CLOSED);
 for(int fd=3;fd<nextfd;fd++)CHECK(descriptors[fd].closed&&descriptors[fd].attempted);
 puts("actual install/store source consumer checks passed; compiler/auth/context remain intercepted, no native qualification");return 0;
}
