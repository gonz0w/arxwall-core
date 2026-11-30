/* SPDX-License-Identifier: BSD-3-Clause */
/* Public literal file reads are real. ALL guardian authority, native PF/TCP,
 * entropy, socket, credential, process, signal, descriptor and time boundaries
 * are intercepted. No live listener, secret, TLS session or child is created. */
#include "../lan.h"
#include "../install.h"
#include "../lan-platform.h"
#include "../verifier-job.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) {fprintf(stderr,"LAN owner fixture line %d\n",__LINE__);exit(1);} } while(0)
static struct {
 const char *mode;
 unsigned char literal[528],original_nonce[32],sent[528],ack[41];size_t sent_size,result_at,ack_size;
 int effects,live[32],closed[32],births,reaps,waits,signals,ingresses,confirms,consumes,acks,accepts;
 int action,confirmed,stopped,reissue_test,release_retirement,entropy_calls,listeners;
 int total_closed[32],reissue_active,issue_start_entropy;
 uint64_t clock;
} f;
static struct arx_guardian_activation *activation=(struct arx_guardian_activation *)&f;
static int is(const char *m) { return !strcmp(f.mode,m); }
static int reissue_mode(void) { return !strncmp(f.mode,"reissue-",8); }
static void effect(void) { CHECK(++f.effects<5000); }
static uint64_t number(const unsigned char *p) { uint64_t n=0;for(unsigned i=0;i<8;i++)n=(n<<8)|p[i];return n; }
int arx_guardian_lan_platform_admission(void) { return is("closed") ? -1 : 0; }
int arx_guardian_activation_current(struct arx_guardian_activation *a) { effect();CHECK(a==activation);if(f.reissue_active && f.entropy_calls==f.issue_start_entropy)CHECK(!f.live[10]);return is("stale") || (is("stale-confirm") && f.result_at>0) ? -1 : 0; }
int arx_guardian_activation_binding(struct arx_guardian_activation *a,struct arx_guardian_activation_binding *b) {
 effect();CHECK(a==activation);memset(b,0,sizeof(*b));b->protocol_version=1;
 memcpy(b->epoch,f.literal+40,32);memcpy(b->job,f.literal+72,32);memcpy(b->request,f.literal+104,32);
 memcpy(b->candidate_revision,f.literal+136,32);memcpy(b->candidate_bundle,f.literal+168,32);memcpy(b->reserved_commit,f.literal+200,32);
 memcpy(b->compiler_profile,f.literal+264,64);b->armed_sequence=number(f.literal+328);b->original_deadline=number(f.literal+336);if(f.reissue_test && is("reissue-job-change"))b->job[0]^=1;if(f.reissue_test && is("reissue-deadline-change"))b->original_deadline++;return 0;
}
struct arx_guardian_verifier_job *arx_guardian_activation_verifier_job(struct arx_guardian_activation *a){CHECK(a==activation);CHECK(0);return NULL;}
const struct arx_guardian_v2_pending *arx_guardian_activation_pending(struct arx_guardian_activation *a){CHECK(a==activation);CHECK(0);return NULL;}
int arx_guardian_verifier_job_available(struct arx_guardian_verifier_job *j,unsigned c,unsigned i){(void)j;(void)c;(void)i;CHECK(0);return -1;}
int arx_guardian_verifier_job_nonce(struct arx_guardian_verifier_job *j,unsigned char n[32]){(void)j;(void)n;CHECK(0);return -1;}
int arx_guardian_verifier_job_birth(struct arx_guardian_verifier_job *j){(void)j;CHECK(0);return -1;}
int arx_guardian_activation_administrator(struct arx_guardian_activation *a,unsigned char *p) { effect();CHECK(a==activation);memcpy(p,f.literal+424,104);return 0; }
int arx_guardian_activation_lan_profile(struct arx_guardian_activation *a,struct arx_guardian_lan_profile *p) {
 effect();CHECK(a==activation);memset(p,0,sizeof(*p));p->family=4;memcpy(p->address,f.literal+396,16);p->port=8443;p->ifindex=2;strcpy(p->interface,"em1");p->rule_count=37;p->management_count=1;p->management_rules[0]=34;if(f.reissue_test && is("reissue-path-change"))p->port++;return 0;
}
int arx_guardian_activation_lan_ingress(struct arx_guardian_activation *a,const struct arx_guardian_lan_profile *p,int fd) {
 effect();CHECK(a==activation && p->port==8443 && fd==11 && f.live[fd]);f.ingresses++;
 if(is("expire-during-ingress") && f.ingresses>1) f.clock=UINT64_C(32000000000);
 return is("ingress") || (is("ingress-confirm") && f.ingresses>1) ? -1 : 0;
}
int arx_guardian_activation_confirm(struct arx_guardian_activation *a,struct arx_guardian_lan_owner *o) {
 effect();CHECK(a==activation);f.confirms++;
 if(arx_guardian_lan_confirm_consume(o,a)) return -1;
 f.consumes++;CHECK(arx_guardian_lan_confirm_consume(o,a)==-1);
 if(is("settlement")) return -1;
 f.confirmed=1;return 0;
}
void arxlo_sha_init(SHA2_CTX *s) { effect();s->used=0; }
void arxlo_sha_update(SHA2_CTX *s,const void *p,size_t n) {
 effect();
 if(s->used==0) CHECK(n==20 && !memcmp(p,"arxwall-lan-path-v1\n",20));
 else if(s->used==20) CHECK(n==32 && !memcmp(p,f.literal+168,32));
 else CHECK(s->used==52 && n==32 && !memcmp(p,f.literal+392,32));
 s->used+=n;
}
void arxlo_sha_final(unsigned char *p,SHA2_CTX *s) { effect();CHECK(s->used==84);memcpy(p,f.literal+360,32); }
int arxlo_entropy(void *p,size_t n) {
 effect();CHECK(n==32);if(f.reissue_active){CHECK(!f.live[10] && f.reaps==f.births);for(int i=11;i<=15;i++)CHECK(!f.live[i]);}f.entropy_calls++;memcpy(p,f.literal+8,n);
 if(f.reissue_test && is("reissue-zero"))memset(p,0,32);
 if(f.reissue_test && (is("reissue-collision") || (is("reissue-aba") && f.entropy_calls==3)))memcpy(p,f.original_nonce,32);
 return is("entropy") || (f.reissue_test && is("reissue-entropy")) ? -1 : 0;
}
int arx_guardian_lan_clock(uint64_t *n) { effect();*n=f.clock;return is("clock") ? -1 : 0; }
static int acquire(int fd) {
 CHECK(fd>=0 && fd<32 && !f.live[fd]);
 if(f.closed[fd]) {
  CHECK((is("get-then-confirm") || reissue_mode()) && f.reaps==f.births);
  if(fd==10)CHECK(f.reissue_test);f.closed[fd]=0;
 }
 f.live[fd]=1;return fd;
}
int arx_guardian_lan_listener(const struct arx_guardian_lan_profile *p,int *out) { effect();CHECK(p->port==8443);f.listeners++;*out=acquire(is("low-listener") ? 0 : 10);return is("listener") ? -1 : 0; }
int arx_guardian_lan_accept(int fd) { effect();CHECK(fd==10 && f.live[fd]);f.accepts++;if(is("accept-again") || is("accept-negative")) {errno=EAGAIN;return is("accept-negative") ? -2 : -1;}if((is("get-then-confirm") && f.accepts==2) || (reissue_mode() && f.accepts>1)) {
 CHECK(f.reaps==f.births && !f.confirms);for(int i=11;i<=15;i++)CHECK(f.closed[i]==1 && !f.live[i]);
 f.sent_size=f.result_at=f.ack_size=0;
 f.action=is("reissue-child-budget") ? 1 : is("reissue-workflow") && f.accepts==2 ? 3 : 2;
 }return acquire(11); }
int arx_guardian_lan_credentials(int *cert,int *key) { effect();*cert=acquire(14);*key=is("credential") ? -1 : acquire(15);if(is("expire-during-setup"))f.clock=UINT64_C(32000000000);return is("credential") ? -1 : 0; }
int arxlo_pair(int family,int type,int protocol,int pair[2]) { effect();CHECK(family==AF_UNIX && type==(SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK) && !protocol);pair[0]=acquire(12);pair[1]=acquire(13);return is("pair") ? -1 : 0; }
pid_t arx_guardian_lan_birth(int control,int accepted,int cert,int key) { effect();CHECK(control==13 && accepted==11 && cert==14 && key==15);if(is("birth-error"))return -1;f.births++;return is("birth-unknown") ? 0 : 7006+f.births; }
int arx_guardian_lan_close(int fd) { effect();CHECK(fd>=0 && fd<32 && f.live[fd] && !f.closed[fd]);f.closed[fd]++;f.total_closed[fd]++;f.live[fd]=0;return (is("close") && fd==13) || (f.reissue_test && is("reissue-close") && fd==10) ? -1 : 0; }
ssize_t arxlo_send(int fd,const void *p,size_t n,int flags) {
 effect();CHECK(fd==12 && f.live[fd] && flags==MSG_NOSIGNAL);
 if(is("send"))return 0;
 if(is("send-negative") || (is("ack-negative") && f.sent_size==528)) {errno=EAGAIN;return -2;}
 if(is("fragment") && n>47)n=47;
 if(f.sent_size<528) {CHECK(n<=528-f.sent_size);memcpy(f.sent+f.sent_size,p,n);f.sent_size+=n;if(f.sent_size==528)CHECK(!memcmp(f.sent,f.literal,528));}
 else {CHECK(n<=41-f.ack_size);memcpy(f.ack+f.ack_size,p,n);f.ack_size+=n;if(f.ack_size==41){CHECK(!memcmp(f.ack,"ARXVS01\n",8) && !memcmp(f.ack+8,f.literal+8,32));CHECK(f.ack[40]==(f.confirmed ? 1 : 2));f.acks++;}}
 return (ssize_t)n;
}
ssize_t arxlo_recv(int fd,void *p,size_t n,int flags) {
 unsigned char r[42];effect();CHECK(fd==12 && f.live[fd] && flags==MSG_DONTWAIT && f.sent_size==528);
 if(is("recv-again")) {errno=EAGAIN;return -1;}
 if(is("recv-negative")) {errno=EAGAIN;return -2;}
 if(is("recv"))return 0;
 memcpy(r,"ARXVA01\n",8);memcpy(r+8,f.literal+8,32);r[40]=(unsigned char)f.action;r[41]=0;
 if(is("bad-result")) r[0]^=1;
 if(is("wrong-nonce"))r[8]^=1;
 if(is("reissue-old-frame") && f.births==2)memcpy(r+8,f.original_nonce,32);
 size_t total=is("extra") ? 42 : 41,take=total-f.result_at;
 if(is("fragment") && take>1)take=1;CHECK(n>=take);memcpy(p,r+f.result_at,take);f.result_at+=take;return (ssize_t)take;
}
int arx_guardian_lan_wait(pid_t child,int *status) { effect();CHECK(child==7006+f.births && f.reaps==f.births-1);f.waits++;if(is("wait") || (f.reissue_test && is("reissue-wait")))return -1;
 if(f.reissue_test && is("reissue-pending") && !f.release_retirement)return 0;if(is("stuck") || is("signal") || (is("stop") && !f.signals))return 0;f.reaps++;*status=is("nonzero");return 1; }
int arx_guardian_lan_signal(pid_t child,int action) { effect();CHECK(child==7006+f.births && f.reaps==f.births-1 && action==++f.signals);return is("signal") ? -1 : 0; }
static void expected_issue(const char *path)
{
 FILE *file=fopen(path,"rb");CHECK(file && fread(f.literal,1,528,file)==528 && fgetc(file)==EOF && !fclose(file));
}
static void test64(unsigned char *p,uint64_t n)
{ for(unsigned i=0;i<8;i++)p[7-i]=(unsigned char)(n>>(i*8)); }
static int drain(struct arx_guardian_lan_owner *o,int target)
{
 int result=0;for(unsigned i=0;i<80 && f.reaps<target && result>=0;i++)result=arx_guardian_lan_step(o);return result;
}
static int reissue_call(struct arx_guardian_lan_owner *o)
{
 int result;f.reissue_active=1;f.issue_start_entropy=f.entropy_calls;
 result=arx_guardian_lan_reissue(o);f.reissue_active=0;return result;
}
static void reissue_test(struct arx_guardian_lan_owner *o)
{
 int result;unsigned calls;
 if(is("reissue-issue-budget")) {
  for(unsigned issue=2;issue<=16;issue++) {
   memcpy(f.literal+8,f.original_nonce,32);f.literal[8]^=(unsigned char)issue;f.reissue_test=1;
   CHECK(reissue_call(o)==1 && f.entropy_calls==(int)issue && f.listeners==(int)issue && !f.births);
  }
  calls=f.effects;CHECK(reissue_call(o)==-1 && f.effects==(int)calls);
  CHECK(arx_guardian_lan_stop(o)==0 && f.total_closed[10]==16);return;
 }
 if(is("reissue-child-budget")) {
  for(int n=1;n<=16;n++) { CHECK(arx_guardian_lan_step(o)==0);result=drain(o,n);CHECK(f.births==n && f.reaps==n && !f.confirms);if(n<16)CHECK(!result); }
  calls=f.effects;CHECK(reissue_call(o)==-1 && f.effects==(int)calls && f.entropy_calls==1);return;
 }
 CHECK(arx_guardian_lan_step(o)==0 && f.births==1);
 if(!is("reissue-pending") && !is("reissue-wait") && !is("reissue-close"))CHECK(drain(o,1)==0 && !f.confirms);
 f.reissue_test=1;expected_issue("native/guardian/tests/testdata/lan-reissue-bootstrap.bin");f.clock=UINT64_C(7000000000);
 if(is("reissue-expired-job"))f.clock=UINT64_C(121000000000);
 if(is("reissue-expired-challenge")) {f.clock=UINT64_C(32000000000);test64(f.literal+344,UINT64_C(32000000000));test64(f.literal+352,UINT64_C(62000000000));}
 if(is("reissue-original-cap")) {f.clock=UINT64_C(110000000000);expected_issue("native/guardian/tests/testdata/lan-reissue-capped.bin");}
 result=reissue_call(o);
 if(is("reissue-pending")) {
  CHECK(!result && f.births==1 && !f.reaps && f.entropy_calls==1 && f.listeners==1 && f.signals==1 && !f.result_at);
  f.release_retirement=1;CHECK(reissue_call(o)==1 && f.reaps==1 && f.births==1 && f.entropy_calls==2);CHECK(!arx_guardian_lan_stop(o));return;
 }
 if(is("reissue-wait") || is("reissue-close")) {
  CHECK(result==-1 && f.entropy_calls==1 && f.listeners==1);
  calls=f.waits;CHECK(reissue_call(o)==-1 && f.waits==(int)calls);
  (void)arx_guardian_lan_step(o);CHECK(f.total_closed[10]==1 && arx_guardian_lan_retired(o)==-1);
  if(is("reissue-wait"))CHECK(f.waits==1 && !f.signals);else CHECK(f.reaps==1);return;
 }
 if(is("reissue-entropy") || is("reissue-zero") || is("reissue-collision") || is("reissue-expired-job") ||
    is("reissue-job-change") || is("reissue-deadline-change") || is("reissue-path-change")) {
  CHECK(result==-1 && f.listeners==1 && f.total_closed[10]==1 && !f.confirms);return;
 }
 CHECK(result==1 && f.listeners==2 && f.births==1 && f.reaps==1 && !f.confirms && f.total_closed[10]==1);
 if(is("reissue-aba")) {
  memcpy(f.literal+8,f.original_nonce,32);f.literal[8]^=64;calls=f.effects;
  CHECK(reissue_call(o)==-1 && f.effects>(int)calls && f.entropy_calls==3 && f.listeners==2 && f.total_closed[10]==2);return;
 }
 CHECK(arx_guardian_lan_step(o)==0 && f.births==2);result=drain(o,2);
 if(is("reissue-old-frame")) { CHECK(result==-1 && !f.confirms && !f.consumes);return; }
 if(is("reissue-workflow")) {
  CHECK(!result && f.reaps==2 && !f.confirms && !f.acks);
  CHECK(arx_guardian_lan_step(o)==0 && f.births==3);result=drain(o,3);
  CHECK(f.reaps==3 && f.ingresses==4);
 } else CHECK(f.reaps==2 && f.ingresses==3);
 CHECK(result==1 && f.confirmed && f.consumes==1 && f.acks==1 && !arx_guardian_lan_retired(o));
 calls=f.effects;CHECK(reissue_call(o)==-1 && f.effects==(int)calls);
}
int main(int argc,char **argv) {
 FILE *input;struct arx_guardian_lan_owner *o;int result=0;
 CHECK(argc==2);f.mode=argv[1];f.clock=UINT64_C(2000000000);f.action=is("display") || is("get-then-confirm") || reissue_mode() ? 1 : is("denied") ? 3 : 2;
 input=fopen("internal/lanverifier/testdata/bootstrap.bin","rb");CHECK(input && fread(f.literal,1,528,input)==528 && fgetc(input)==EOF && !fclose(input));
 memcpy(f.original_nonce,f.literal+8,32);
 CHECK(!arx_guardian_lan_activation_retired(activation));
 o=arx_guardian_lan_open(activation);
 if(is("closed")) {CHECK(!o && !f.effects);return 0;}
 if(is("entropy") || is("listener") || is("clock") || is("low-listener") || is("stale")) {CHECK(!o && !f.births);return 0;}
 CHECK(o && arx_guardian_lan_confirm_consume(o,activation)==-1);
 if(reissue_mode()) { reissue_test(o);return 0; }
 if(is("expire"))f.clock=UINT64_C(32000000000);
 if(is("backward"))f.clock--;
 result=arx_guardian_lan_step(o);
 if(is("accept-again")) {CHECK(!result && !f.births && f.accepts==1);CHECK(!arx_guardian_lan_stop(o));return 0;}
 if(is("close")) {CHECK(result==-1);(void)arx_guardian_lan_step(o);CHECK(f.reaps==1 && f.closed[13]==1 && arx_guardian_lan_retired(o)==-1);return 0;}
 if(is("ingress") || is("credential") || is("pair") || is("birth-error") || is("birth-unknown") || is("expire") || is("backward") || is("accept-negative") || is("expire-during-setup")) {CHECK(result==-1 && !f.confirms);return 0;}
 CHECK(!result && f.births==1 && f.closed[13]);
 if(is("stop") || is("stuck") || is("signal")) {
  CHECK(arx_guardian_lan_stop(o)==-1 && f.closed[10]);
  for(unsigned i=0;i<4;i++) { (void)arx_guardian_lan_step(o);f.clock+=UINT64_C(1000000000); }
  if(is("stop")) CHECK(f.reaps==1 && !arx_guardian_lan_retired(o));
  else CHECK(arx_guardian_lan_retired(o)==-1);
  CHECK(!f.confirms);return 0;
 }
 for(unsigned i=0;i<80 && !f.reaps && result>=0;i++)result=arx_guardian_lan_step(o);
 if(is("get-then-confirm")) {
  CHECK(!result && f.reaps==1 && !f.confirms && !f.acks && arx_guardian_lan_retired(o)==-1);
  f.clock+=UINT64_C(5000000000);CHECK(arx_guardian_lan_step(o)==0 && f.births==2);
  for(unsigned i=0;i<80 && f.reaps<2;i++) result=arx_guardian_lan_step(o);
  CHECK(result==1 && f.reaps==2 && f.confirms==1 && f.consumes==1 && f.acks==1 && f.ingresses==3);
  CHECK(!arx_guardian_lan_retired(o) && !arx_guardian_lan_activation_retired(activation));return 0;
 }
 if(is("display") || is("denied")) {CHECK(!f.confirms && f.reaps==1);CHECK(!arx_guardian_lan_stop(o) && !arx_guardian_lan_retired(o));return 0;}
 if(is("bad-result") || is("wrong-nonce") || is("extra") || is("send") || is("recv") || is("stale-confirm") || is("send-negative") || is("recv-negative")) {CHECK(result==-1 && !f.confirmed);return 0;}
 if(is("ack-negative")) {CHECK(result==-1 && f.confirmed && !f.acks);return 0;}
 if(is("recv-again")) {CHECK(!result && !f.confirms);CHECK(arx_guardian_lan_stop(o)==-1);return 0;}
 if(is("ingress-confirm") || is("settlement")) {CHECK(result==-1 && !f.confirmed && f.acks==1);return 0;}
 if(is("expire-during-ingress")) {CHECK(result==-1 && !f.confirmed && !f.consumes);return 0;}
 if(is("wait")) {CHECK(result==-1 && arx_guardian_lan_activation_retired(activation)==-1);for(unsigned i=0;i<3;i++)(void)arx_guardian_lan_step(o);CHECK(f.waits==1 && !f.signals);return 0;}
 CHECK(f.confirmed && f.confirms==1 && f.consumes==1 && f.acks==1 && f.reaps==1 && f.ingresses==2);
 CHECK(result==1 && !arx_guardian_lan_retired(o) && !arx_guardian_lan_activation_retired(activation));
 CHECK(arx_guardian_lan_confirm_consume(o,activation)==-1 && arx_guardian_lan_step(o)==-1);
 for(unsigned i=0;i<32;i++) CHECK(!f.live[i]);
 return 0;
}
