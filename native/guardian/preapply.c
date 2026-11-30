/* SPDX-License-Identifier: BSD-3-Clause */
#include "preapply.h"
#include "compiler.h"
#include "lan-platform.h"
#include "verifier-job.h"
#include <stdint.h>
#include <string.h>
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_PREAPPLY_TEST)
#ifndef ARX_PREAPPLY_TEST
#include <sys/socket.h>
#include <errno.h>
#include <sha2.h>
#endif
#define SECOND UINT64_C(1000000000)
#define ATTEMPTS 4096U
enum { LISTENER,ACCEPTED,PARENT,CHILD,CERTIFICATE,PRIVATE_KEY,REFS };
enum { READY=1,EXCHANGING,RETIRING,GRANTED,STOPPED,RETIRED };
struct original_child {
 pid_t pid;int reaped,status,wait_uncertain,term_attempted,kill_attempted;
 int fd[REFS-1],closed[REFS-1];
};
struct arx_guardian_apply_grant { struct arx_guardian_preapply *owner;int consumed; };
static struct arx_guardian_preapply {
 struct arx_guardian_install_owner *install;
 const struct arx_guardian_apply_plan *plan;
 struct arx_guardian_preapply_binding binding;
 struct arx_guardian_verifier_job *job;
 struct arx_guardian_apply_grant grant;
 struct original_child history[16];
 struct { unsigned char nonce[32];int listener,close_attempted,close_ok;uint64_t issued,expires; } issues[16];
 unsigned issues_used;
 unsigned births;int phase,fd[REFS],closed[REFS],uncertain,revoked,proof,eof,receipt,stopping,stop_timed;
 unsigned char nonce[32],action[32];
 uint64_t last,issued,expires,stop_at;
 size_t sent,received,acked;
} owners[ATTEMPTS];
static unsigned used;
/* ONE live workspace; archives retain all birth/close/nonce resource histories.
 * Reuse is allowed only after the preceding owner is physically known retired
 * and its grant consumed or revoked. No compiler DATA copy/writable alias. */
static struct {
 struct arx_guardian_preapply *active;
 struct arx_guardian_lan_profile profile;
 const unsigned char *compiler;
 size_t compiler_bytes;
 unsigned char header[840],result[74],ack[73];
} work;
_Static_assert(sizeof(owners)<16U*1024U*1024U,"bounded preapply metadata, not RSS proof");
static int known(struct arx_guardian_preapply *o)
{ for(unsigned i=0;i<used;i++)if(o==&owners[i])return 1;return 0; }
int arx_guardian_preapply_observed_listener(const struct arx_guardian_install_owner *install,int *fd)
{
 struct arx_guardian_preapply *o=work.active;
 if(!install||!fd)return -1;
 *fd=-1;
 if(!o||o->install!=install||o->fd[LISTENER]<0)return 0;
 if(o->uncertain||o->closed[LISTENER]||o->fd[LISTENER]<3)return -1;
 *fd=o->fd[LISTENER];
 return 0;
}
static void put32(unsigned char *p,uint32_t n){for(unsigned i=0;i<4;i++)p[3-i]=(unsigned char)(n>>(i*8));}
static void put64(unsigned char *p,uint64_t n){for(unsigned i=0;i<8;i++)p[7-i]=(unsigned char)(n>>(i*8));}
static int clock_now(struct arx_guardian_preapply *o,uint64_t *n)
{if(arx_guardian_lan_clock(n) || !*n || *n<o->last){o->uncertain=1;return -1;}o->last=*n;return 0;}
static struct original_child *child(struct arx_guardian_preapply *o)
{return o->births ? &o->history[o->births-1]:NULL;}
static int retain(struct arx_guardian_preapply *o,unsigned slot,int fd)
{
 if(fd<0)return -1;
 for(unsigned i=0;i<REFS;i++)if(o->fd[i]==fd){o->uncertain=1;return -1;}
 o->fd[slot]=fd;o->closed[slot]=0;
 if(!slot && o->issues_used)o->issues[o->issues_used-1].listener=fd;
 if(slot && child(o))child(o)->fd[slot-1]=fd;
 return fd<3 ? -1:0;
}
static int close_ref(struct arx_guardian_preapply *o,unsigned slot)
{
 if(o->fd[slot]<0)return 0;
 if(o->closed[slot])return -1;
 o->closed[slot]=1;if(!slot && o->issues_used)o->issues[o->issues_used-1].close_attempted=1;
 if(slot && child(o))child(o)->closed[slot-1]=1;
 if(arx_guardian_lan_close(o->fd[slot])){o->uncertain=1;return -1;}
 if(!slot && o->issues_used)o->issues[o->issues_used-1].close_ok=1;
 o->fd[slot]=-1;return 0;
}
static int connection_close(struct arx_guardian_preapply *o)
{
 struct original_child *h=child(o);int bad=0;
 if(h && h->pid>0 && !h->reaped)return -1;
 for(unsigned i=1;i<REFS;i++)if(close_ref(o,i))bad=1;
 return bad ? -1:0;
}
static int physically_retired(struct arx_guardian_preapply *o)
{
 struct original_child *h=child(o);
 if(o->uncertain || (h && h->pid>0 && !h->reaped))return -1;
 for(unsigned i=0;i<REFS;i++)if(o->fd[i]>=0)return -1;
 return 0;
}
static int context_current(struct arx_guardian_preapply *o)
{
 struct arx_guardian_preapply_binding b;const unsigned char *frame;size_t n=0;
 if(work.active!=o || arx_guardian_apply_plan_current(o->plan))return -1;
 memset(&b,0,sizeof(b));
 if(arx_guardian_apply_plan_binding(o->plan,&b) || memcmp(&b,&o->binding,sizeof(b)))return -1;
 frame=arx_guardian_apply_plan_compiler(o->plan,&n);
 return !frame || frame!=work.compiler || n!=work.compiler_bytes ? -1:0;
}
int arx_guardian_preapply_stop(struct arx_guardian_preapply *o)
{
 uint64_t now;
 if(!known(o))return -1;
 if(!o->stopping){o->stopping=1;o->revoked=1;(void)close_ref(o,LISTENER);
  if(!clock_now(o,&now)){o->stop_timed=1;o->stop_at=now;}}
 o->phase=STOPPED;
 if(!child(o) || child(o)->pid<=0 || child(o)->reaped){(void)connection_close(o);if(!physically_retired(o))o->phase=RETIRED;}
 return o->phase==RETIRED ? 0:-1;
}
static int fail(struct arx_guardian_preapply *o){(void)arx_guardian_preapply_stop(o);return -1;}
static int bootstrap(struct arx_guardian_preapply *o)
{
 unsigned char admin[104],full[32],*w=work.header,*p=w+624;uint64_t now;SHA2_CTX h;
 static const unsigned char domain[]="arxwall-preapply-action-v1\n",zero[32]={0};
 if(o->issues_used>=16 || context_current(o) || arx_guardian_apply_plan_verifier(o->plan,admin) ||
  arx_guardian_apply_plan_lan(o->plan,&work.profile) || clock_now(o,&now) ||
  now<o->binding.created || now>=o->binding.expires || now>UINT64_MAX-30*SECOND)return -1;
 o->issues[o->issues_used++].listener=-1;
 if(arx_guardian_verifier_job_nonce(o->job,o->nonce))return -1;
 o->issued=now;o->expires=now+30*SECOND;if(o->expires>o->binding.expires)o->expires=o->binding.expires;
 memcpy(o->issues[o->issues_used-1].nonce,o->nonce,32);o->issues[o->issues_used-1].issued=o->issued;o->issues[o->issues_used-1].expires=o->expires;
 memset(w,0,840);memcpy(w,"ARXPL02\n",8);memcpy(w+8,o->nonce,32);
 memcpy(w+40,o->binding.epoch,32);put64(w+72,o->binding.sequence);
 memcpy(w+80,o->binding.confirmed_revision,32);memcpy(w+112,o->binding.confirmed_bundle,32);
 memcpy(w+144,o->binding.plan_id,32);memcpy(w+176,o->binding.request_id,32);memcpy(w+208,o->binding.job,32);
 memcpy(w+240,o->binding.reserved_commit,32);memcpy(w+272,o->binding.key_digest,32);memcpy(w+304,o->binding.normalized_request,32);
 memcpy(w+336,o->binding.candidate_revision,32);memcpy(w+368,o->binding.candidate_bundle,32);memcpy(w+400,o->binding.compiler_profile,64);
 memcpy(w+464,o->binding.pf_hash,32);memcpy(w+496,o->binding.compiler_hash,32);memcpy(w+528,o->binding.expected_selector,32);
 memcpy(w+560,o->binding.native_binding,32);memcpy(w+592,o->binding.topology_binding,32);
 p[0]=(unsigned char)work.profile.family;p[2]=(unsigned char)(work.profile.port>>8);p[3]=(unsigned char)work.profile.port;
 memcpy(p+4,work.profile.address,16);put32(p+20,work.profile.ifindex);
 put32(w+656,(uint32_t)work.compiler_bytes);w[664]=w[665]=1;
 put64(w+672,o->binding.created);put64(w+680,o->binding.expires);put64(w+688,o->issued);put64(w+696,o->expires);
 memcpy(w+736,admin,104);memset(admin,0,sizeof(admin));
 SHA256Init(&h);SHA256Update(&h,work.compiler,work.compiler_bytes);SHA256Final(full,&h);
 if(memcmp(full,o->binding.compiler_hash,32) || memcmp(full,o->binding.candidate_bundle,32) || !memcmp(o->nonce,zero,32))return -1;
 SHA256Init(&h);SHA256Update(&h,domain,sizeof(domain)-1);SHA256Update(&h,w+8,696);SHA256Update(&h,w+736,104);
 SHA256Update(&h,work.compiler,work.compiler_bytes);SHA256Final(w+704,&h);memcpy(o->action,w+704,32);
 return context_current(o);
}
static int listener(struct arx_guardian_preapply *o)
{
 int fd=-1,bad;uint64_t now;
 if(bootstrap(o))return fail(o);
 bad=arx_guardian_lan_listener(&work.profile,&fd);if(fd>=0 && retain(o,LISTENER,fd))bad=-1;
 if(bad || fd<3 || context_current(o) || clock_now(o,&now) || now>=o->expires)return fail(o);
 o->phase=READY;o->stopping=o->stop_timed=o->revoked=0;return 1;
}
struct arx_guardian_preapply *arx_guardian_preapply_open(struct arx_guardian_install_owner *i)
{
 struct arx_guardian_preapply *o;const struct arx_guardian_apply_plan *p;
 if(arx_guardian_lan_platform_admission() || !i || used>=ATTEMPTS)return NULL;
 if(work.active && (physically_retired(work.active) || (!work.active->revoked && !work.active->grant.consumed)))return NULL;
 p=arx_guardian_install_apply_plan(i);if(!p || arx_guardian_apply_plan_current(p))return NULL;
 for(unsigned n=0;n<used;n++)if(owners[n].plan==p)return NULL;
 o=&owners[used++];o->install=i;o->plan=p;o->grant.owner=o;
 for(unsigned n=0;n<REFS;n++)o->fd[n]=-1;
 for(unsigned n=0;n<16;n++)for(unsigned r=0;r<REFS-1;r++)o->history[n].fd[r]=-1;
 memset(&o->binding,0,sizeof(o->binding));
 if(arx_guardian_apply_plan_binding(p,&o->binding) || o->binding.protocol_version!=2 ||
  o->binding.sequence>UINT64_MAX-2 || !o->binding.created || o->binding.expires<=o->binding.created ||
  o->binding.expires-o->binding.created>300*SECOND)return NULL;
 work.active=o;work.compiler=arx_guardian_apply_plan_compiler(p,&work.compiler_bytes);
 if(!work.compiler || work.compiler_bytes<24 || work.compiler_bytes>ARX_GUARDIAN_COMPILER_OUTPUT_MAX ||
  !(o->job=arx_guardian_verifier_job_begin(p)) || listener(o)!=1){(void)fail(o);return NULL;}
 return o;
}
static int birth(struct arx_guardian_preapply *o)
{
 int fd,pair[2]={-1,-1},cert=-1,key=-1,bad;pid_t pid;uint64_t now;
 if(o->births>=16 || arx_guardian_verifier_job_available(o->job,1,0))return fail(o);
 fd=arx_guardian_lan_accept(o->fd[LISTENER]);
 if(fd<0)return fd==-1 && (errno==EAGAIN || errno==EWOULDBLOCK) ? 0:fail(o);
 ++o->births;
 if(retain(o,ACCEPTED,fd) || arx_guardian_verifier_job_birth(o->job) || arx_guardian_apply_plan_ingress(o->plan,fd))return fail(o);
 bad=arx_guardian_lan_credentials(&cert,&key);
 if(cert>=0 && retain(o,CERTIFICATE,cert))bad=-1;
 if(key>=0 && retain(o,PRIVATE_KEY,key))bad=-1;
 if(bad || cert<3 || key<3)return fail(o);
 bad=socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair);
 if(pair[0]>=0 && retain(o,PARENT,pair[0]))bad=-1;if(pair[1]>=0 && retain(o,CHILD,pair[1]))bad=-1;
 if(bad || pair[0]<3 || pair[1]<3 || context_current(o) || clock_now(o,&now) || now>=o->expires)return fail(o);
 pid=arx_guardian_lan_birth(pair[1],fd,cert,key);
 if(pid==0 || pid==1){o->uncertain=1;return fail(o);}if(pid<0)return fail(o);
 child(o)->pid=pid;
 if(close_ref(o,CHILD))return fail(o);
 o->sent=o->received=o->acked=0;o->eof=o->receipt=o->proof=0;memset(work.result,0,sizeof(work.result));
 o->phase=EXCHANGING;return 0;
}
static int observe(struct arx_guardian_preapply *o,uint64_t now,int stop)
{
 struct original_child *h=child(o);int status,r;
 if(!h || h->pid<=0 || h->reaped)return 0;if(h->wait_uncertain)return -1;
 r=arx_guardian_lan_wait(h->pid,&status);
 if(r!=0 && r!=1){h->wait_uncertain=1;o->uncertain=1;return -1;}
 if(r==1){h->reaped=1;h->status=status;return 0;}
 if(stop){
  if(!o->stop_timed){o->stop_at=now;o->stop_timed=1;}
  if(!h->term_attempted){h->term_attempted=1;if(arx_guardian_lan_signal(h->pid,1))o->uncertain=1;}
  else if(now>=o->stop_at && now-o->stop_at>=SECOND && !h->kill_attempted){h->kill_attempted=1;if(arx_guardian_lan_signal(h->pid,2))o->uncertain=1;}
  else if(now>=o->stop_at && now-o->stop_at>=2*SECOND)o->uncertain=1;
 }
 return o->uncertain ? -1:0;
}
static int exchange(struct arx_guardian_preapply *o)
{
 ssize_t n;size_t remaining;const unsigned char *data;uint64_t now;
 if(o->sent<840+work.compiler_bytes){
  if(o->sent<840){data=work.header+o->sent;remaining=840-o->sent;}
  else{data=work.compiler+(o->sent-840);remaining=work.compiler_bytes-(o->sent-840);}
  n=send(o->fd[PARENT],data,remaining,MSG_NOSIGNAL);
  if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR))return 0;
  if(n<=0 || (size_t)n>remaining)return fail(o);o->sent+=(size_t)n;return 0;
 }
 n=recv(o->fd[PARENT],work.result+o->received,sizeof(work.result)-o->received,MSG_DONTWAIT);
 if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR))return 0;
 if(n<=0 || (size_t)n>sizeof(work.result)-o->received)return fail(o);
 o->received+=(size_t)n;if(o->received<73)return 0;
 if(o->received!=73 || memcmp(work.result,"ARXPA02\n",8) || memcmp(work.result+8,o->nonce,32) ||
  memcmp(work.result+40,o->action,32) || work.result[72]<1 || work.result[72]>3)return fail(o);
 if(work.result[72]==2){
  if(context_current(o) || arx_guardian_apply_plan_ingress(o->plan,o->fd[ACCEPTED]) ||
   clock_now(o,&now) || now>=o->expires)return fail(o);
  o->proof=1;o->receipt=1;(void)close_ref(o,LISTENER);
  if(o->uncertain)return fail(o);
  memcpy(work.ack,"ARXPS02\n",8);memcpy(work.ack+8,o->nonce,32);memcpy(work.ack+40,o->action,32);work.ack[72]=1;
 }
 o->phase=RETIRING;return 0;
}
int arx_guardian_preapply_step(struct arx_guardian_preapply *o)
{
 uint64_t now;ssize_t n;unsigned char extra;struct original_child *h;
 if(!known(o) || work.active!=o || o->phase==RETIRED || o->phase==GRANTED)return -1;
 if(clock_now(o,&now)){(void)fail(o);(void)observe(o,0,0);if(child(o) && child(o)->reaped)(void)connection_close(o);return -1;}
 if(o->phase==STOPPED){(void)observe(o,now,1);if(!child(o) || child(o)->reaped || child(o)->pid<=0){(void)connection_close(o);if(!physically_retired(o))o->phase=RETIRED;}return -1;}
 if(context_current(o) || now>=o->expires)return fail(o);
 if(o->phase==READY)return birth(o);
 if(o->phase==EXCHANGING)return exchange(o);
 if(o->phase!=RETIRING)return fail(o);
 if(o->receipt && o->acked<73){
  n=send(o->fd[PARENT],work.ack+o->acked,73-o->acked,MSG_NOSIGNAL);
  if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR))return 0;
  if(n<=0 || (size_t)n>73-o->acked)return fail(o);o->acked+=(size_t)n;return 0;
 }
 if(!o->eof){
  n=recv(o->fd[PARENT],&extra,1,MSG_DONTWAIT);
  if(n==0)o->eof=1;
  else if(n!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR))return fail(o);
 }
 if(observe(o,now,0))return fail(o);h=child(o);
 if(!h || !h->reaped || !o->eof)return 0;
 if(h->status || connection_close(o))return fail(o);
 if(o->proof){if(close_ref(o,LISTENER) || physically_retired(o) || context_current(o) || clock_now(o,&now) || now>=o->expires)return fail(o);o->phase=GRANTED;return 1;}
 o->phase=READY;return 0;
}
struct arx_guardian_apply_grant *arx_guardian_preapply_grant(struct arx_guardian_preapply *o)
{
 uint64_t now;
 if(!known(o) || work.active!=o || o->phase!=GRANTED || o->revoked || o->grant.consumed ||
  o->uncertain || physically_retired(o) || context_current(o) || clock_now(o,&now) || now>=o->expires ||
  arx_guardian_verifier_job_available(o->job,2,1))return NULL;
 return &o->grant;
}
int arx_guardian_preapply_grant_consume(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p)
{
 struct arx_guardian_preapply *o=NULL;
 for(unsigned n=0;n<used;n++)if(g==&owners[n].grant){o=&owners[n];break;}
 if(!o || o->plan!=p || arx_guardian_preapply_grant(o)!=g)return -1;
 g->consumed=1;work.compiler=NULL;work.compiler_bytes=0;return 0;
}
int arx_guardian_preapply_grant_operation(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char out[32])
{
 for(unsigned n=0;n<used;n++)if(g==&owners[n].grant && g->consumed && owners[n].plan==p && out){memcpy(out,owners[n].nonce,32);return 0;}
 return -1;
}
int arx_guardian_preapply_grant_action(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char out[32])
{
 for(unsigned n=0;n<used;n++)if(g==&owners[n].grant && g->consumed && owners[n].plan==p && out){memcpy(out,owners[n].action,32);return 0;}
 return -1;
}
struct arx_guardian_verifier_job *arx_guardian_preapply_grant_job(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p)
{for(unsigned n=0;n<used;n++)if(g==&owners[n].grant && g->consumed && owners[n].plan==p)return owners[n].job;return NULL;}
int arx_guardian_preapply_retired(struct arx_guardian_preapply *o)
{return known(o) ? physically_retired(o):-1;}
int arx_guardian_preapply_plan_retired(const struct arx_guardian_apply_plan *p)
{
 if(!p)return -1;
 for(unsigned i=0;i<used;i++)if(owners[i].plan==p && physically_retired(&owners[i]))return -1;
 return 0;
}
int arx_guardian_preapply_reissue(struct arx_guardian_preapply *o)
{
 uint64_t now;
 if(!known(o) || work.active!=o || o->uncertain || o->grant.consumed || o->proof)return -1;
 if(!o->stopping)(void)arx_guardian_preapply_stop(o);
 if(o->uncertain || clock_now(o,&now) || now>=o->binding.expires || context_current(o))return -1;
 if(physically_retired(o)){(void)arx_guardian_preapply_step(o);return o->uncertain ? -1:0;}
 return listener(o);
}
#else
struct arx_guardian_preapply *arx_guardian_preapply_open(struct arx_guardian_install_owner *i){(void)i;return NULL;}
int arx_guardian_preapply_step(struct arx_guardian_preapply *o){(void)o;return -1;}
int arx_guardian_preapply_stop(struct arx_guardian_preapply *o){(void)o;return -1;}
int arx_guardian_preapply_retired(struct arx_guardian_preapply *o){(void)o;return -1;}
int arx_guardian_preapply_plan_retired(const struct arx_guardian_apply_plan *p){return p ? 0:-1;}
int arx_guardian_preapply_reissue(struct arx_guardian_preapply *o){(void)o;return -1;}
int arx_guardian_preapply_observed_listener(const struct arx_guardian_install_owner *o,int *fd)
{(void)o;if(fd)*fd=-1;return -1;}
struct arx_guardian_apply_grant *arx_guardian_preapply_grant(struct arx_guardian_preapply *o){(void)o;return NULL;}
int arx_guardian_preapply_grant_consume(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p){(void)g;(void)p;return -1;}
int arx_guardian_preapply_grant_operation(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char b[32]){(void)g;(void)p;(void)b;return -1;}
int arx_guardian_preapply_grant_action(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p,unsigned char b[32]){(void)g;(void)p;(void)b;return -1;}
struct arx_guardian_verifier_job *arx_guardian_preapply_grant_job(struct arx_guardian_apply_grant *g,const struct arx_guardian_apply_plan *p){(void)g;(void)p;return NULL;}
#endif
