/* SPDX-License-Identifier: BSD-3-Clause */
#include "lan.h"
#include "install.h"
#include "lan-platform.h"
#include "verifier-job.h"
#include "store-v2.h"
#include <stdint.h>
#include <string.h>
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_LAN_OWNER_TEST)
#ifndef ARX_LAN_OWNER_TEST
#include <sys/socket.h>
#include <errno.h>
#include <sha2.h>
#include <unistd.h>
#endif
#define SECOND UINT64_C(1000000000)
enum { LISTENER, ACCEPTED, PARENT, CHILD, CERTIFICATE, PRIVATE_KEY, REFS };
enum { READY=1, EXCHANGING, RETIRING, STOPPED, UNCERTAIN, RETIRED };
struct issue_history {
 unsigned char nonce[32];int valid,listener,close_attempted;
 uint64_t issued,expires;
};
struct child_history {
 pid_t child;int reaped,status,wait_uncertain,term_attempted,kill_attempted;
 int refs[REFS-1],close_attempted[REFS-1];
};
static struct arx_guardian_lan_owner {
 struct arx_guardian_activation *activation;
 struct arx_guardian_activation_binding binding;
 struct arx_guardian_lan_profile *profile;
 struct arx_guardian_verifier_job *verifier_job;
 unsigned char wire[528],nonce[32],result[42],ack[41];
 int attempted,phase,fd[REFS],closed[REFS],uncertain,revoked,stopping,consumed;
 unsigned issues;int reissuing;struct issue_history issue_history[16];
 struct child_history child_history[16];
 int births, reaped,status,wait_uncertain,stop_timed,term_attempted,kill_attempted,confirm_attempted,confirmed;
 pid_t child; /* assigned ONLY by actual native fork */
 size_t sent,received,acked;
 uint64_t last,expires,stop_at;
} owners[4096];
static unsigned owners_used;
static struct arx_guardian_lan_owner *active_owner;
static struct arx_guardian_lan_profile active_profile;
_Static_assert(sizeof(owners)<32U*1024U*1024U,"fixed archived LAN metadata, not RSS proof");
static int known_owner(struct arx_guardian_lan_owner *o)
{ for(unsigned i=0;i<owners_used;i++)if(o==&owners[i])return 1;return 0; }
static void put32(unsigned char *p,uint32_t n)
{ for(unsigned i=0;i<4;i++) p[3-i]=(unsigned char)(n>>(8*i)); }
static void put64(unsigned char *p,uint64_t n)
{ for(unsigned i=0;i<8;i++) p[7-i]=(unsigned char)(n>>(8*i)); }
static int current_time(struct arx_guardian_lan_owner *o,uint64_t *now)
{
 if(arx_guardian_lan_clock(now) || *now<o->last) { o->uncertain=1;return -1; }
 o->last=*now;return 0;
}
static int close_ref(struct arx_guardian_lan_owner *o,unsigned slot)
{
 if(o->fd[slot]<0) return 0;
 if(o->closed[slot]) return -1;
 o->closed[slot]=1;
 if(slot==LISTENER && o->issues) o->issue_history[o->issues-1].close_attempted=1;
 else if(slot>LISTENER && o->births>0 && o->births<=16) o->child_history[o->births-1].close_attempted[slot-1]=1;
 if(arx_guardian_lan_close(o->fd[slot])) { o->uncertain=1;return -1; }
 o->fd[slot]=-1;return 0;
}
static int retain(struct arx_guardian_lan_owner *o,unsigned slot,int fd)
{
 if(fd<0) return -1;
 for(unsigned i=0;i<REFS;i++) if(o->fd[i]==fd) { o->uncertain=1;return -1; }
 o->fd[slot]=fd;o->closed[slot]=0;
 if(slot==LISTENER && o->issues) o->issue_history[o->issues-1].listener=fd;
 else if(slot>LISTENER && o->births>0 && o->births<=16) o->child_history[o->births-1].refs[slot-1]=fd;
 return fd<3 ? -1 : 0;
}
static int connection_close(struct arx_guardian_lan_owner *o)
{
 int bad=0;
 if(o->child>0 && !o->reaped) return -1;
 for(unsigned i=ACCEPTED;i<REFS;i++) if(close_ref(o,i)) bad=1;
 return bad ? -1 : 0;
}
static int retired(struct arx_guardian_lan_owner *o)
{
 if(o->uncertain || (o->child>0 && !o->reaped)) return -1;
 for(unsigned i=0;i<REFS;i++) if(o->fd[i]>=0) return -1;
 o->phase=RETIRED;return 0;
}
int arx_guardian_lan_stop(struct arx_guardian_lan_owner *o)
{
 uint64_t now;
 if(!known_owner(o) || !o->attempted) return -1;
 if(!o->stopping) {
  o->stopping=1;o->revoked=1;
  /* Revoke first, before any clock, descriptor close or child retirement. */
  (void)close_ref(o,LISTENER);
  if(current_time(o,&now)) o->uncertain=1;else { o->stop_at=now;o->stop_timed=1; }
 }
 o->phase=o->uncertain ? UNCERTAIN : STOPPED;
 if(o->child<=0 || o->reaped) { (void)connection_close(o);return retired(o); }
 return -1;
}
static int fail(struct arx_guardian_lan_owner *o)
{ (void)arx_guardian_lan_stop(o);return -1; }
static int bootstrap(struct arx_guardian_lan_owner *o)
{
 static const unsigned char domain[]="arxwall-lan-path-v1\n",zero[32]={0};
 unsigned char administrator[104],nonce[32],*w=o->wire,*p=w+392;uint64_t now;SHA2_CTX hash;
 struct arx_guardian_activation_binding b;struct arx_guardian_lan_profile profile;
 struct issue_history *h;int again=o->issues!=0;
 /* No issued generation or old input is overwritten before SAME-active proof.
  * The actual activation returns its cached installed-map profile. */
 memset(&b,0,sizeof(b));memset(&profile,0,sizeof(profile));
 if(o->issues>=16 || o->births>=16 || o->uncertain || o->wait_uncertain || o->consumed || o->confirm_attempted ||
     arx_guardian_activation_current(o->activation) || arx_guardian_activation_binding(o->activation,&b) ||
     arx_guardian_activation_administrator(o->activation,administrator) ||
     arx_guardian_activation_lan_profile(o->activation,&profile) ||
     (again && (memcmp(&b,&o->binding,sizeof(b)) || memcmp(administrator,o->wire+424,104) ||
       memcmp(&profile,o->profile,sizeof(profile)))) || current_time(o,&now) || !now ||
     now>=b.original_deadline || now>UINT64_MAX-30*SECOND ||
     (b.protocol_version!=1 && b.protocol_version!=2)) return -1;
 if(b.protocol_version==2) {
  struct arx_guardian_verifier_job *job=arx_guardian_activation_verifier_job(o->activation);
  if(!job || (again && job!=o->verifier_job))return -1;
  o->verifier_job=job;
 }
 h=&o->issue_history[o->issues++]; /* bounded attempt, including entropy failure */
 if((b.protocol_version==2 ? arx_guardian_verifier_job_nonce(o->verifier_job,nonce):getentropy(nonce,32)) || !memcmp(nonce,zero,32)) return -1;
 for(unsigned i=0;i+1<o->issues;i++)
  if(o->issue_history[i].valid && !memcmp(nonce,o->issue_history[i].nonce,32)) return -1;
 memcpy(h->nonce,nonce,32);h->valid=1; /* burn before subsequent clocks/listener */
 if(arx_guardian_activation_current(o->activation) || current_time(o,&now) || !now ||
     now>=b.original_deadline || now>UINT64_MAX-30*SECOND) return -1;
 h->issued=now;h->expires=now+30*SECOND;if(h->expires>b.original_deadline)h->expires=b.original_deadline;
 o->binding=b;*o->profile=profile;memcpy(o->nonce,nonce,32);o->expires=h->expires;
 memset(w,0,528);memcpy(w,b.protocol_version==2 ? "ARXVL02\n":"ARXVL01\n",8);memcpy(w+8,o->nonce,32);
 memcpy(w+40,b.epoch,32);memcpy(w+72,b.job,32);memcpy(w+104,b.request,32);
 memcpy(w+136,b.candidate_revision,32);memcpy(w+168,b.candidate_bundle,32);memcpy(w+200,b.reserved_commit,32);
 memcpy(w+232,administrator+40,32);memcpy(w+264,b.compiler_profile,64);
 put64(w+328,b.armed_sequence);put64(w+336,b.original_deadline);put64(w+344,h->issued);put64(w+352,o->expires);
 p[0]=(unsigned char)o->profile->family;p[2]=(unsigned char)(o->profile->port>>8);p[3]=(unsigned char)o->profile->port;
 memcpy(p+4,o->profile->address,16);put32(p+20,o->profile->ifindex);
 SHA256Init(&hash);SHA256Update(&hash,domain,sizeof(domain)-1);SHA256Update(&hash,b.candidate_bundle,32);SHA256Update(&hash,p,32);SHA256Final(w+360,&hash);
 memcpy(w+424,administrator,104);memset(administrator,0,sizeof(administrator));
 return arx_guardian_activation_current(o->activation);
}
static int issue_listener(struct arx_guardian_lan_owner *o)
{
 int listener=-1,result;uint64_t now;
 if(o->uncertain || o->wait_uncertain || (o->child>0 && !o->reaped)) return -1;
 for(unsigned i=0;i<REFS;i++) if(o->fd[i]>=0) return -1;
 /* Begin a new known-retired slot lifetime, never erase archived receipts. */
 o->stopping=o->stop_timed=0;o->revoked=1;
 if(bootstrap(o)) return fail(o);
 result=arx_guardian_lan_listener(o->profile,&listener);
 if(listener>=0 && retain(o,LISTENER,listener)) result=-1;
 if(result || listener<3 || arx_guardian_activation_current(o->activation) || current_time(o,&now) ||
     now>=o->expires || now>=o->binding.original_deadline) return fail(o);
 /* Only known-retired prior slots can reach here. Their histories are kept. */
 o->revoked=o->stopping=o->stop_timed=0;o->reissuing=0;o->phase=READY;
 return 1;
}
struct arx_guardian_lan_owner *arx_guardian_lan_open(struct arx_guardian_activation *a)
{
 struct arx_guardian_lan_owner *o;
 /* Both joint gates stay closed before all OS work. Actual owner archive never
  * resets original child/close histories. One profile workspace is live. */
 if(arx_guardian_lan_platform_admission() || owners_used>=4096 || !a || arx_guardian_activation_current(a))return NULL;
 if(active_owner && retired(active_owner))return NULL;
 for(unsigned i=0;i<owners_used;i++)if(owners[i].activation==a)return NULL;
 o=&owners[owners_used++];o->attempted=1;o->activation=a;o->phase=READY;o->profile=&active_profile;
 for(unsigned i=0;i<REFS;i++)o->fd[i]=-1;
 active_owner=o;
 return issue_listener(o)==1 ? o:NULL;
}
static int birth(struct arx_guardian_lan_owner *o)
{
 int accepted,pair[2]={-1,-1},cert=-1,key=-1,bad;pid_t child;uint64_t now;
 if(o->births>=16 || (o->binding.protocol_version==2 && arx_guardian_verifier_job_available(o->verifier_job,1,0))) return fail(o);
 accepted=arx_guardian_lan_accept(o->fd[LISTENER]);
 if(accepted<0) return accepted==-1 && (errno==EAGAIN || errno==EWOULDBLOCK) ? 0 : fail(o);
 ++o->births;
 if(retain(o,ACCEPTED,accepted) || (o->binding.protocol_version==2 && arx_guardian_verifier_job_birth(o->verifier_job)) || arx_guardian_activation_lan_ingress(o->activation,o->profile,accepted)) return fail(o);
 bad=arx_guardian_lan_credentials(&cert,&key);
 if(cert>=0 && retain(o,CERTIFICATE,cert)) bad=-1;
 if(key>=0 && retain(o,PRIVATE_KEY,key)) bad=-1;
 if(bad || cert<3 || key<3) return fail(o);
 bad=socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair);
 if(pair[0]>=0 && retain(o,PARENT,pair[0])) bad=-1;
 if(pair[1]>=0 && retain(o,CHILD,pair[1])) bad=-1;
 if(bad || pair[0]<3 || pair[1]<3) return fail(o);
 if(arx_guardian_activation_current(o->activation) || current_time(o,&now) ||
     now>=o->expires || now>=o->binding.original_deadline) return fail(o);
 child=arx_guardian_lan_birth(pair[1],accepted,cert,key);
 if(child==0 || child==1) { o->uncertain=1;return fail(o); }
 if(child<0) return fail(o);
 o->child=child;o->reaped=0;o->status=1;o->term_attempted=o->kill_attempted=0;
 o->child_history[o->births-1].child=child;
 if(close_ref(o,CHILD)) return fail(o);
 o->sent=o->received=o->acked=0;o->confirm_attempted=0;memset(o->result,0,sizeof(o->result));
 o->phase=EXCHANGING;return 0;
}
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *o,struct arx_guardian_activation *a)
{
 uint64_t now;
 if(!known_owner(o) || a!=o->activation || o->phase!=EXCHANGING || o->revoked || o->consumed ||
     !o->confirm_attempted || o->received!=41 || o->result[40]!=2 || !o->child || o->reaped ||
     memcmp(o->result,o->binding.protocol_version==2 ? "ARXVA02\n":"ARXVA01\n",8) || memcmp(o->result+8,o->nonce,32) || current_time(o,&now) ||
     now>=o->expires || now>=o->binding.original_deadline || arx_guardian_activation_current(a) ||
     arx_guardian_activation_lan_ingress(a,o->profile,o->fd[ACCEPTED]) ||
     current_time(o,&now) || now>=o->expires || now>=o->binding.original_deadline) return -1;
 o->consumed=1;return 0;
}
static int exchange(struct arx_guardian_lan_owner *o)
{
 ssize_t n;
 if(o->sent<528) {
  n=send(o->fd[PARENT],o->wire+o->sent,528-o->sent,MSG_NOSIGNAL);
  if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
  if(n<=0 || (size_t)n>528-o->sent) return fail(o);
  o->sent+=(size_t)n;if(o->sent<528) return 0;
 }
 n=recv(o->fd[PARENT],o->result+o->received,sizeof(o->result)-o->received,MSG_DONTWAIT);
 if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
 if(n<=0 || (size_t)n>sizeof(o->result)-o->received) return fail(o);
 o->received+=(size_t)n;
 if(o->received<41) return 0;
 if(o->received!=41 || memcmp(o->result,o->binding.protocol_version==2 ? "ARXVA02\n":"ARXVA01\n",8) || memcmp(o->result+8,o->nonce,32) ||
     o->result[40]<1 || o->result[40]>3) return fail(o);
 if(o->result[40]==2) {
  o->confirm_attempted=1;
  if(!arx_guardian_activation_confirm(o->activation,o)) o->confirmed=1;
  /* This call can finish AFTER admission deadline. No competing recovery is
   * requested. A failed/uncertain commit yields no positive response. */
  memcpy(o->ack,o->binding.protocol_version==2 ? "ARXVS02\n":"ARXVS01\n",8);memcpy(o->ack+8,o->nonce,32);o->ack[40]=o->confirmed ? 1 : 2;
  o->revoked=1;(void)close_ref(o,LISTENER);
 }
 o->phase=RETIRING;return 0;
}
static int observe_child(struct arx_guardian_lan_owner *o,uint64_t now,int stop)
{
 int status,result;
 if(o->child<=0 || o->reaped) return 0;
 if(o->wait_uncertain) return -1;
 result=arx_guardian_lan_wait(o->child,&status);
 if(result!=0 && result!=1) { o->uncertain=1;o->wait_uncertain=1;o->child_history[o->births-1].wait_uncertain=1;return -1; }
 if(result==1) { o->reaped=1;o->status=status;o->child_history[o->births-1].reaped=1;o->child_history[o->births-1].status=status;return 0; }
 if(!stop) return 0;
 if(!o->stop_timed) { o->stop_at=now;o->stop_timed=1; }
 if(!o->term_attempted) {
  o->term_attempted=1;o->child_history[o->births-1].term_attempted=1;
  if(arx_guardian_lan_signal(o->child,1)) o->uncertain=1;
 } else if(now>=o->stop_at && now-o->stop_at>=SECOND && !o->kill_attempted) {
  o->kill_attempted=1;o->child_history[o->births-1].kill_attempted=1;
  if(arx_guardian_lan_signal(o->child,2)) o->uncertain=1;
 } else if(now>=o->stop_at && now-o->stop_at>=2*SECOND) o->uncertain=1;
 return o->uncertain ? -1 : 0;
}
int arx_guardian_lan_step(struct arx_guardian_lan_owner *o)
{
 uint64_t now;ssize_t n;
 if(!known_owner(o) || active_owner!=o || !o->attempted || o->phase==RETIRED) return -1;
 if(current_time(o,&now)) {
  (void)fail(o);
  /* Clock/close failure does not erase an otherwise original child. A failed
   * wait is different: that exact identity is never signalled/adopted again. */
  (void)observe_child(o,0,0);
  if(o->reaped || o->child<=0) (void)connection_close(o);
  return -1;
 }
 if(o->phase==STOPPED || o->phase==UNCERTAIN) {
  (void)observe_child(o,now,1);
  if(o->reaped || o->child<=0) { (void)connection_close(o);(void)retired(o); }
  return -1;
 }
 if(o->phase==READY || o->phase==EXCHANGING) {
  if(now>=o->expires || now>=o->binding.original_deadline || arx_guardian_activation_current(o->activation)) return fail(o);
  if(o->phase==READY) return birth(o);
  return exchange(o);
 }
 if(o->phase!=RETIRING) return fail(o);
 if(o->confirm_attempted && o->acked<41) {
  n=send(o->fd[PARENT],o->ack+o->acked,41-o->acked,MSG_NOSIGNAL);
  if(n>0 && (size_t)n<=41-o->acked) o->acked+=(size_t)n;
  else if(n==-1 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) { /* nonblocking */ }
  else return fail(o);
 }
 /* Retirement work never renews admission or competes with commit/recovery. */
 if(now>=o->expires) { (void)arx_guardian_lan_stop(o);return o->confirmed ? 1 : -1; }
 if(observe_child(o,now,0)) return fail(o);
 if(!o->reaped) return o->confirmed ? 1 : 0;
 if(connection_close(o)) return fail(o);
 if(o->confirm_attempted) { (void)close_ref(o,LISTENER);return retired(o) ? -1 : o->confirmed ? 1 : -1; }
 if(o->status || o->births>=16) return fail(o);
 o->phase=READY;return 0;
}
int arx_guardian_lan_reissue(struct arx_guardian_lan_owner *o)
{
 uint64_t now;
 if(!known_owner(o) || active_owner!=o || !o->attempted || o->uncertain || o->wait_uncertain || o->consumed || o->confirm_attempted ||
     o->confirmed || o->issues>=16 || o->births>=16) return -1;
 if(!o->reissuing) {
  o->reissuing=1;
  /* Revoke before close/clock/retirement; no stale result is read afterward. */
  (void)arx_guardian_lan_stop(o);
 }
 if(o->uncertain || o->wait_uncertain) return -1;
 if(current_time(o,&now) || now>=o->binding.original_deadline || arx_guardian_activation_current(o->activation)) return -1;
 if(o->child>0 && !o->reaped) {
  (void)arx_guardian_lan_step(o);
  if(o->uncertain || o->wait_uncertain) return -1;
  if(!o->reaped) return 0;
 }
 if(connection_close(o) || retired(o)) return -1;
 /* No unknown identity/FD/clock state can be cleared here. Only the new issue
  * uses known-retired slots; old PID/wait/close histories remain immutable. */
 o->reissuing=0;
 return issue_listener(o);
}
int arx_guardian_lan_retired(struct arx_guardian_lan_owner *o)
{ return known_owner(o) && o->attempted && !retired(o) ? 0 : -1; }
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *a)
{
 for(unsigned i=0;i<owners_used;i++)if(owners[i].activation==a)return retired(&owners[i]);
 for(unsigned i=0;i<owners_used;i++)if(retired(&owners[i]))return -1;
 return 0;
}
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *o,const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_confirmation_data *out)
{
 if(!known_owner(o) || !out || !p || o->binding.protocol_version!=2 || !o->consumed || !o->confirm_attempted ||
  o->received!=41 || o->result[40]!=2 || memcmp(o->wire,"ARXVL02\n",8) || memcmp(o->result,"ARXVA02\n",8) ||
  memcmp(o->result+8,o->nonce,32) || arx_guardian_activation_pending(o->activation)!=p)return -1;
 memcpy(out->nonce,o->nonce,32);memcpy(out->bootstrap,o->wire,528);memcpy(out->result,o->result,41);return 0;
}
#else
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *o,const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_confirmation_data *out){(void)o;(void)p;(void)out;return -1;}
struct arx_guardian_lan_owner *arx_guardian_lan_open(struct arx_guardian_activation *a) { (void)a;return NULL; }
int arx_guardian_lan_step(struct arx_guardian_lan_owner *o) { (void)o;return -1; }
int arx_guardian_lan_stop(struct arx_guardian_lan_owner *o) { (void)o;return -1; }
int arx_guardian_lan_reissue(struct arx_guardian_lan_owner *o) { (void)o;return -1; }
int arx_guardian_lan_retired(struct arx_guardian_lan_owner *o) { (void)o;return -1; }
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *o,struct arx_guardian_activation *a) { (void)o;(void)a;return -1; }
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *a) { (void)a;return 0; }
#endif
