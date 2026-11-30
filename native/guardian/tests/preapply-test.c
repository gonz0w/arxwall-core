/* SPDX-License-Identifier: BSD-3-Clause */
/* Public fixture-file reads only. EVERY product authority/socket/descriptor/
 * entropy/clock/process/wait/signal/SHA boundary is intercepted below. */
#include "../preapply.h"
#include "../verifier-job.h"
#include "../lan.h"
#include "../install.h"
#include "../store-v2.h"
#include "../lan-platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"preapply fixture line%d\n",__LINE__);exit(1);}}while(0)
static struct {
 const char *mode;unsigned char header[840],first_header[840],frame[9961],final[528],sent[10801],ack[73];
 size_t sent_n,result_n,ack_n;unsigned effects,entropy,births,reaps,waits,signals,ingress;
 int live[32],closed[32],total_closed[32],stage,round,release,proof,commits,reissuing;
 uint64_t now;
 struct arx_guardian_verifier_job *job;
} f;
static struct arx_guardian_apply_plan *plan=(struct arx_guardian_apply_plan *)&f;
static struct arx_guardian_install_owner *install=(struct arx_guardian_install_owner *)&f;
static struct arx_guardian_activation *activation=(struct arx_guardian_activation *)&f;
static struct arx_guardian_v2_pending *pending=(struct arx_guardian_v2_pending *)&f;
static int is(const char *s){return !strcmp(s,f.mode);}
static int reissue_mode(void){return !strncmp(f.mode,"reissue-",8);}
static int connected(void){return is("connected") || is("final-cross-version") || is("final-nonce-collision");}
static void effect(void){CHECK(++f.effects<20000);}
static uint64_t be64(const unsigned char *p){uint64_t n=0;for(unsigned i=0;i<8;i++)n=(n<<8)|p[i];return n;}
static void read_literal(const char *path,void *out,size_t n){FILE *in=fopen(path,"rb");CHECK(in && fread(out,1,n,in)==n && fgetc(in)==EOF && !fclose(in));}
int arx_guardian_lan_platform_admission(void){return is("closed") ? -1:0;}
const struct arx_guardian_apply_plan *arx_guardian_install_apply_plan(struct arx_guardian_install_owner *o){effect();CHECK(o==install);return plan;}
int arx_guardian_apply_plan_current(const struct arx_guardian_apply_plan *p){effect();CHECK(p==plan);return is("stale") || (is("stale-result") && f.result_n) ? -1:0;}
int arx_guardian_apply_plan_binding(const struct arx_guardian_apply_plan *p,struct arx_guardian_preapply_binding *b){
 effect();CHECK(p==plan);memset(b,0,sizeof(*b));
 memcpy(b->epoch,f.header+40,32);b->sequence=be64(f.header+72);memcpy(b->confirmed_revision,f.header+80,32);memcpy(b->confirmed_bundle,f.header+112,32);
 memcpy(b->plan_id,f.header+144,32);memcpy(b->request_id,f.header+176,32);memcpy(b->job,f.header+208,32);memcpy(b->reserved_commit,f.header+240,32);
 memcpy(b->key_digest,f.header+272,32);memcpy(b->normalized_request,f.header+304,32);memcpy(b->candidate_revision,f.header+336,32);memcpy(b->candidate_bundle,f.header+368,32);
 memcpy(b->compiler_profile,f.header+400,64);memcpy(b->pf_hash,f.header+464,32);memcpy(b->compiler_hash,f.header+496,32);memcpy(b->expected_selector,f.header+528,32);
 memcpy(b->native_binding,f.header+560,32);memcpy(b->topology_binding,f.header+592,32);b->created=be64(f.header+672);b->expires=be64(f.header+680);b->protocol_version=2;return 0;
}
const unsigned char *arx_guardian_apply_plan_compiler(const struct arx_guardian_apply_plan *p,size_t *n){effect();CHECK(p==plan);*n=sizeof(f.frame);return f.frame;}
int arx_guardian_apply_plan_verifier(const struct arx_guardian_apply_plan *p,unsigned char a[104]){effect();CHECK(p==plan);memcpy(a,f.header+736,104);return 0;}
static void profile(struct arx_guardian_lan_profile *p){memset(p,0,sizeof(*p));p->family=4;p->port=8443;p->ifindex=2;memcpy(p->address,f.header+628,16);strcpy(p->interface,"em1");p->rule_count=37;p->management_count=1;p->management_rules[0]=34;}
int arx_guardian_apply_plan_lan(const struct arx_guardian_apply_plan *p,struct arx_guardian_lan_profile *out){effect();CHECK(p==plan);profile(out);return 0;}
int arx_guardian_apply_plan_ingress(const struct arx_guardian_apply_plan *p,int fd){effect();CHECK(p==plan && fd==11 && f.live[fd]);++f.ingress;if(is("expire-ingress") && f.ingress>1)f.now=UINT64_C(32000000000);return is("ingress") ? -1:0;}
int arx_guardian_activation_current(struct arx_guardian_activation *a){effect();CHECK(a==activation && f.stage);return 0;}
int arx_guardian_activation_binding(struct arx_guardian_activation *a,struct arx_guardian_activation_binding *b){
 effect();CHECK(a==activation && f.stage);memset(b,0,sizeof(*b));memcpy(b->epoch,f.final+40,32);memcpy(b->job,f.final+72,32);memcpy(b->request,f.final+104,32);memcpy(b->candidate_revision,f.final+136,32);memcpy(b->candidate_bundle,f.final+168,32);memcpy(b->reserved_commit,f.final+200,32);memcpy(b->compiler_profile,f.final+264,64);b->armed_sequence=be64(f.final+328);b->original_deadline=be64(f.final+336);b->protocol_version=2;return 0;
}
int arx_guardian_activation_administrator(struct arx_guardian_activation *a,unsigned char out[104]){effect();CHECK(a==activation && f.stage);memcpy(out,f.final+424,104);return 0;}
int arx_guardian_activation_lan_profile(struct arx_guardian_activation *a,struct arx_guardian_lan_profile *p){effect();CHECK(a==activation && f.stage);profile(p);return 0;}
int arx_guardian_activation_lan_ingress(struct arx_guardian_activation *a,const struct arx_guardian_lan_profile *p,int fd){effect();CHECK(a==activation && f.stage && p->port==8443 && fd==11 && f.live[fd]);f.ingress++;return 0;}
struct arx_guardian_verifier_job *arx_guardian_activation_verifier_job(struct arx_guardian_activation *a){CHECK(a==activation && f.stage && f.job);return f.job;}
const struct arx_guardian_v2_pending *arx_guardian_activation_pending(struct arx_guardian_activation *a){CHECK(a==activation && f.stage);return pending;}
int arx_guardian_activation_confirm(struct arx_guardian_activation *a,struct arx_guardian_lan_owner *o){
 struct arx_guardian_v2_confirmation_data data;effect();CHECK(a==activation && f.stage && f.round==2);
 CHECK(!arx_guardian_lan_confirm_consume(o,a));CHECK(!arx_guardian_lan_confirmation_data(o,pending,&data));
 CHECK(!memcmp(data.bootstrap,f.final,528) && !memcmp(data.result,"ARXVA02\n",8) && data.result[40]==2);++f.commits;return 0;
}
void arxpa_sha_init(SHA2_CTX *h){effect();h->used=0;}
void arxpa_sha_update(SHA2_CTX *h,const void *p,size_t n){effect();CHECK(n<=sizeof(h->data)-h->used);memcpy(h->data+h->used,p,n);h->used+=n;}
void arxpa_sha_final(unsigned char *out,SHA2_CTX *h){
 effect();
 if(h->used==sizeof(f.frame)){CHECK(!memcmp(h->data,f.frame,sizeof(f.frame)));memcpy(out,f.header+496,32);}
 else if(h->used==27+696+104+sizeof(f.frame)){
  CHECK(!memcmp(h->data,"arxwall-preapply-action-v1\n",27) && !memcmp(h->data+27,f.header+8,696) && !memcmp(h->data+723,f.header+736,104) && !memcmp(h->data+827,f.frame,sizeof(f.frame)));memcpy(out,f.header+704,32);
 }else{CHECK(f.stage && h->used==84 && !memcmp(h->data,"arxwall-lan-path-v1\n",20) && !memcmp(h->data+20,f.final+168,32) && !memcmp(h->data+52,f.final+392,32));memcpy(out,f.final+360,32);}
}
int arxpa_entropy(void *p,size_t n){effect();CHECK(n==32);++f.entropy;memset(p,is("final-nonce-collision") ? 17:(is("budget-nonce") ? 16+(int)f.entropy:(f.reissuing ? 19:(f.stage ? 18:17))),32);return is("entropy") ? -1:0;}
static int acquire(int fd){CHECK(fd>=0 && fd<32 && !f.live[fd]);if(f.closed[fd]){CHECK(f.reaps==f.births);f.closed[fd]=0;}f.live[fd]=1;return fd;}
int arx_guardian_lan_clock(uint64_t *n){effect();*n=f.now;return is("clock") ? -1:0;}
int arx_guardian_lan_listener(const struct arx_guardian_lan_profile *p,int *out){effect();CHECK(p->port==8443);*out=acquire(is("low-listener") ? 0:10);return is("listener") ? -1:0;}
int arx_guardian_lan_accept(int fd){effect();CHECK(fd==10 && f.live[fd]);if(is("accept-again")){errno=EAGAIN;return -1;}f.sent_n=f.result_n=f.ack_n=0;if(f.stage)++f.round;return acquire(11);}
int arx_guardian_lan_credentials(int *cert,int *key){effect();*cert=acquire(14);*key=is("credentials") ? -1:acquire(15);return is("credentials") ? -1:0;}
int arxpa_pair(int family,int type,int protocol,int pair[2]){effect();CHECK(family==AF_UNIX && type==(SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK) && !protocol);pair[0]=acquire(12);pair[1]=acquire(13);return is("pair") ? -1:0;}
pid_t arx_guardian_lan_birth(int control,int tcp,int cert,int key){effect();CHECK(control==13 && tcp==11 && cert==14 && key==15 && f.reaps==f.births);if(is("birth-error"))return -1;++f.births;return is("birth-unknown") ? 0:(pid_t)(7000+f.births);}
int arx_guardian_lan_close(int fd){effect();CHECK(fd>=0 && fd<32 && f.live[fd] && !f.closed[fd]);f.closed[fd]=1;f.total_closed[fd]++;f.live[fd]=0;return (is("close-child") && fd==13) || ((is("close-listener") || (is("reissue-close") && f.reissuing)) && fd==10) ? -1:0;}
ssize_t arxpa_send(int fd,const void *p,size_t n,int flags){
 size_t total=f.stage ? 528:10801;effect();CHECK(fd==12 && f.live[fd] && flags==MSG_NOSIGNAL);
 int ack=f.sent_n==total;
 if((!ack && is("send-zero")) || (ack && is("ack-zero")))return 0;
 if((!ack && is("send-negative")) || (ack && is("ack-negative"))){errno=EAGAIN;return -2;}
 if((!ack && is("send-oversize")) || (ack && is("ack-oversize")))return (ssize_t)n+1;
 if(is("fragment") && n>47)n=47;
 if(!ack){CHECK(n<=total-f.sent_n);memcpy(f.sent+f.sent_n,p,n);f.sent_n+=n;
  if(f.sent_n==total){if(f.stage)CHECK(!memcmp(f.sent,f.final,528));else CHECK(!memcmp(f.sent,f.header,840) && !memcmp(f.sent+840,f.frame,sizeof(f.frame)));}
 }else{size_t count=f.stage ? 41:73;CHECK(n<=count-f.ack_n);memcpy(f.ack+f.ack_n,p,n);f.ack_n+=n;
  if(f.ack_n==count){CHECK(!memcmp(f.ack,f.stage ? "ARXVS02\n":"ARXPS02\n",8));CHECK(f.ack[count-1]==1);CHECK(!memcmp(f.ack+8,f.stage ? f.final+8:f.header+8,32));if(!f.stage)CHECK(!memcmp(f.ack+40,f.header+704,32));}
 }
 return (ssize_t)n;
}
ssize_t arxpa_recv(int fd,void *out,size_t capacity,int flags){
 unsigned char result[74];size_t total=f.stage ? 41:73;effect();CHECK(fd==12 && f.live[fd] && flags==MSG_DONTWAIT && f.sent_n==(f.stage ? 528:10801));
 if(f.result_n==total){if(is("eof-extra")){*(unsigned char *)out=1;return 1;}if(is("eof-again")){errno=EAGAIN;return -1;}return 0;}
 if(is("recv-zero"))return 0;if(is("recv-negative")){errno=EAGAIN;return -2;}if(is("recv-oversize"))return (ssize_t)capacity+1;
 if(f.stage){memcpy(result,is("final-cross-version") ? "ARXVA01\n":"ARXVA02\n",8);memcpy(result+8,f.final+8,32);result[40]=f.round==1 ? 1:2;}
 else{memcpy(result,"ARXPA02\n",8);memcpy(result+8,f.header+8,32);memcpy(result+40,f.header+704,32);result[72]=is("display") || (reissue_mode() && !f.reissuing) || (is("child-budget") && f.births<15) ? 1:is("denied") ? 3:2;}
 if(is("reissue-stale") && f.reissuing){memcpy(result+8,f.first_header+8,32);memcpy(result+40,f.first_header+704,32);}
 if(is("wrong-magic"))result[0]^=1;if(is("wrong-nonce"))result[8]^=1;if(is("wrong-action"))result[40]^=1;if(is("wrong-code"))result[total-1]=4;
 if(is("extra")){result[total++]=0;}size_t n=total-f.result_n;if(is("fragment") && n>1)n=1;CHECK(n<=capacity);memcpy(out,result+f.result_n,n);f.result_n+=n;return (ssize_t)n;
}
int arx_guardian_lan_wait(pid_t pid,int *status){effect();CHECK(pid==(pid_t)(7000+f.births) && f.reaps+1==f.births);++f.waits;if(is("wait-unknown"))return -1;if(is("wait-pending") && !f.release)return 0;++f.reaps;*status=is("nonzero");return 1;}
int arx_guardian_lan_signal(pid_t pid,int action){effect();CHECK(pid==(pid_t)(7000+f.births) && f.reaps+1==f.births && action>=1 && action<=2);++f.signals;return 0;}
int main(int argc,char **argv){
 CHECK(argc==2);f.mode=argv[1];f.now=UINT64_C(2000000000);
 read_literal("internal/lanverifier/testdata/preapply-bootstrap.bin",f.header,sizeof(f.header));read_literal("internal/policycompiler/testdata/initial-baseline.bin",f.frame,sizeof(f.frame));read_literal("internal/lanverifier/testdata/final-v2-bootstrap.bin",f.final,sizeof(f.final));
 if(is("budget-nonce") || is("budget-birth")){
  struct arx_guardian_verifier_job *j=arx_guardian_verifier_job_begin(plan);unsigned char nonce[32];CHECK(j);
  for(unsigned i=0;i<16;i++){if(is("budget-nonce"))CHECK(!arx_guardian_verifier_job_nonce(j,nonce));else CHECK(!arx_guardian_verifier_job_birth(j));}
  unsigned effects=f.effects;CHECK(is("budget-nonce") ? arx_guardian_verifier_job_nonce(j,nonce)==-1:arx_guardian_verifier_job_birth(j)==-1);CHECK(f.effects==effects);
  CHECK(arx_guardian_verifier_job_available((struct arx_guardian_verifier_job *)f.frame,0,0)==-1);return 0;
 }
 struct arx_guardian_preapply *o=arx_guardian_preapply_open(install);int r=0;
 if(is("closed")){CHECK(!o && !f.effects);return 0;}
 if(is("stale") || is("entropy") || is("clock") || is("listener") || is("low-listener")){CHECK(!o && !f.births);return 0;}
 CHECK(o && !arx_guardian_preapply_grant(o));
 if(reissue_mode()){
  for(unsigned i=0;i<1000 && !f.reaps;i++){r=arx_guardian_preapply_step(o);CHECK(!r);}
  CHECK(f.births==1 && f.reaps==1 && !arx_guardian_preapply_grant(o));
  memcpy(f.first_header,f.header,840);read_literal("internal/lanverifier/testdata/preapply-reissue.bin",f.header,840);f.reissuing=1;f.now=UINT64_C(3000000000);
  r=arx_guardian_preapply_reissue(o);
  if(is("reissue-close")){CHECK(r==-1 && f.entropy==1 && f.total_closed[10]==1);unsigned n=f.effects;CHECK(arx_guardian_preapply_reissue(o)==-1 && f.effects==n && f.total_closed[10]==1);return 0;}
  CHECK(r==1 && f.entropy==2 && f.total_closed[10]==1);r=0;
  for(unsigned i=0;i<1000;i++){r=arx_guardian_preapply_step(o);if(r)break;}
  if(is("reissue-stale")){CHECK(r==-1 && !arx_guardian_preapply_grant(o));return 0;}
  CHECK(r==1 && f.births==2 && f.reaps==2 && f.total_closed[10]==2);struct arx_guardian_apply_grant *g=arx_guardian_preapply_grant(o);CHECK(g && !arx_guardian_preapply_grant_consume(g,plan));return 0;
 }
 if(is("child-budget")){
  for(unsigned i=0;i<1000;i++){r=arx_guardian_preapply_step(o);if(r)break;}
  CHECK(r==1 && f.births==15 && f.reaps==15 && !arx_guardian_preapply_grant(o));CHECK(!arx_guardian_preapply_stop(o));return 0;
 }
 if(is("expired"))f.now=UINT64_C(32000000000);
 if(is("accept-again")){CHECK(!arx_guardian_preapply_step(o) && !f.births && !arx_guardian_preapply_stop(o));return 0;}
 for(unsigned i=0;i<1000;i++){r=arx_guardian_preapply_step(o);if(r || f.reaps)break;}
 if(is("display") || is("denied")){CHECK(!r && !arx_guardian_preapply_grant(o) && f.reaps==1);CHECK(!arx_guardian_preapply_stop(o));return 0;}
 if(is("wait-pending")){CHECK(!r && !arx_guardian_preapply_grant(o) && !f.reaps);f.release=1;for(unsigned i=0;i<20 && r==0;i++)r=arx_guardian_preapply_step(o);}
 if(is("wait-unknown")){unsigned waits=f.waits;CHECK(r==-1 && waits==1);for(unsigned i=0;i<3;i++)(void)arx_guardian_preapply_step(o);CHECK(f.waits==waits && !f.signals && !arx_guardian_preapply_grant(o));return 0;}
 if(is("eof-again")){CHECK(!arx_guardian_preapply_grant(o));(void)arx_guardian_preapply_stop(o);return 0;}
 if(is("normal") || is("fragment") || is("wait-pending") || is("consume-twice") || is("foreign-plan") || connected())CHECK(r==1);
 if(r!=1){CHECK(r==-1 && !arx_guardian_preapply_grant(o));return 0;}
 CHECK(!strcmp(f.mode,"normal") || is("fragment") || is("wait-pending") || connected() || is("consume-twice") || is("foreign-plan") || is("child-budget"));
 CHECK(f.reaps==1 && !arx_guardian_preapply_retired(o));
 struct arx_guardian_apply_grant *g=arx_guardian_preapply_grant(o);CHECK(g);
 if(is("foreign-plan")){CHECK(arx_guardian_preapply_grant_consume(g,(const struct arx_guardian_apply_plan *)f.frame)==-1);CHECK(arx_guardian_preapply_grant(o)==g);}
 CHECK(!arx_guardian_preapply_grant_consume(g,plan));CHECK(arx_guardian_preapply_grant_consume(g,plan)==-1 && !arx_guardian_preapply_grant(o));
 unsigned char action[32],operation[32];CHECK(!arx_guardian_preapply_grant_action(g,plan,action) && !memcmp(action,f.header+704,32));CHECK(!arx_guardian_preapply_grant_operation(g,plan,operation) && !memcmp(operation,f.header+8,32));
 f.job=arx_guardian_preapply_grant_job(g,plan);CHECK(f.job);
 if(connected()){
  for(unsigned fd=0;fd<32;fd++)CHECK(!f.live[fd]);f.stage=1;
  struct arx_guardian_lan_owner *lan=arx_guardian_lan_open(activation);
  if(is("final-nonce-collision")){CHECK(!lan && f.births==1 && !f.commits);return 0;}
  CHECK(lan);r=0;for(unsigned i=0;i<1000;i++){r=arx_guardian_lan_step(lan);if(r)break;}
  if(is("final-cross-version")){CHECK(r==-1 && !f.commits);return 0;}
  CHECK(r==1 && f.commits==1 && f.births==3 && f.reaps==3 && !arx_guardian_lan_retired(lan));
  CHECK(!arx_guardian_verifier_job_available(f.job,13,14));
 }
 return 0;
}
