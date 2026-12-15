/* SPDX-License-Identifier: BSD-3-Clause */
/*8.0 closure expectations authored before adapter edits, NOT RUN. All target
 * effects are intercepted; selected field views do not prove native ABI. */
/* Admitted-target build: ARX_LAN_PLATFORM_TEST, forced include
 * tests/lan-platform-test-ops.h for this file and lan-platform.c. Added modes:
 * guard-{79,current,uid,euid,gid,egid,system,machine,uname}, wait-{stop,trap,
 * wrong,echild,eintr,signaled}, ingress-rtable-{zero-zero,zero-minusone,
 * minusone-minusone,one-zero,minus2-zero}; ingress-rtable tests STACK=1.
 * No integrated native fixture runner is supplied or executed here. */
#include "../lan-platform.h"
#include <errno.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"LAN fixture line%d mode%s\n",__LINE__,f.mode);exit(1); } } while(0)
static struct {
 const char *mode;unsigned calls,original,at,ends,sockets,binds,listens,accepts,forks,closes,signals,waits,dups,drop,unveils,execed,exited;
 int duplicated[7],stage,file_limit,after_closefrom,controlfd,tcpfd;struct passwd pw;struct group gr;char *members[1];jmp_buf jump;
} f;
static int is(const char *s) { return !strcmp(f.mode,s); }
static int first_stage(void) { return is("child-busy") ? 28 : 8; }
static void call(void) { CHECK(++f.calls<2000); }
static void profile(struct arx_guardian_lan_profile *p)
{
 memset(p,0,sizeof(*p));p->family=4;p->address[0]=10;p->address[3]=1;p->port=8443;
 strcpy(p->interface,"em0");p->ifindex=2;p->rule_count=3;p->management_count=2;p->management_rules[1]=1;
}
uid_t arxl_getuid(void){call();return is("guard-uid")?1:0;}uid_t arxl_geteuid(void){call();return is("guard-euid")?1:0;}
gid_t arxl_getgid(void){call();return is("guard-gid")?1:0;}gid_t arxl_getegid(void){call();return is("guard-egid")?1:0;}
int arxl_uname(struct utsname *h){call();memset(h,0,sizeof(*h));strcpy(h->sysname,is("guard-system")?"OtherBSD":"OpenBSD");strcpy(h->release,is("guard-79")?"7.9":is("guard-current")?"8.0-current":"8.0");strcpy(h->machine,is("guard-machine")?"arm64":"amd64");return is("guard-uname")?-1:0;}
unsigned arxl_if_nametoindex(const char *s){call();CHECK(!strcmp(s,"em0"));return is("plan-ifindex") ? 0 : 2;}
static void sockaddr(struct sockaddr *out,socklen_t *n,int peer)
{
 struct sockaddr_in a;memset(&a,0,sizeof(a));a.sin_len=sizeof(a);a.sin_family=AF_INET;a.sin_port=htons(peer ? 49152 : 8443);
 unsigned char *b=(unsigned char *)&a.sin_addr;b[0]=10;b[3]=peer ? 2 : 1;
 if(peer && is("ingress-loopback")) b[0]=127;
 if(peer && is("ingress-local")) b[3]=1;
 if(!peer && is("ingress-wronglocal")) b[3]=3;
 CHECK(*n>=sizeof(a));memcpy(out,&a,sizeof(a));*n=sizeof(a);
}
int arxl_getpeername(int fd,struct sockaddr *s,socklen_t *n){call();CHECK(fd==4);sockaddr(s,n,1);return is("ingress-peer-error") ? -1 : 0;}
int arxl_getsockname(int fd,struct sockaddr *s,socklen_t *n){call();CHECK(fd==f.controlfd || fd==f.tcpfd);if(fd==f.controlfd){s->sa_family=AF_UNIX;*n=sizeof(struct sockaddr);return 0;}sockaddr(s,n,0);return 0;}
int arxl_getsockopt(int fd,int level,int opt,void *v,socklen_t *n){call();CHECK((fd==f.controlfd||fd==f.tcpfd)&&level==SOL_SOCKET&&opt==SO_TYPE&&*n==sizeof(int));*(int *)v=SOCK_STREAM;return 0;}
int arxl_getifaddrs(struct ifaddrs **out){
 static struct ifaddrs a;static struct sockaddr_in s;call();memset(&a,0,sizeof(a));memset(&s,0,sizeof(s));
 s.sin_family=AF_INET;((unsigned char *)&s.sin_addr)[0]=10;((unsigned char *)&s.sin_addr)[3]=1;
 a.ifa_name="em0";a.ifa_flags=IFF_UP;a.ifa_addr=(struct sockaddr *)&s;if(is("plan-loopif"))a.ifa_flags|=IFF_LOOPBACK;
 *out=&a;return is("plan-iferror") ? -1 : 0;
}
void arxl_freeifaddrs(struct ifaddrs *p){call();CHECK(p);}
static void rule(struct pfioc_rule *r,unsigned at)
{
 struct pf_rule *q=&r->rule;r->nr=at;q->nr=at;
 strcpy(q->label,at==0 ? "arx_management_0" : at==1 ? "arx_management_1" : "arx_default");
 strcpy(q->ifname,"em0");q->af=AF_INET;q->action=PF_PASS;q->direction=PF_IN;q->quick=1;q->proto=IPPROTO_TCP;
 q->keep_state=PF_STATE_NORMAL;q->rule_flag=PFRULE_IFBOUND;q->dst.port_op=PF_OP_EQ;q->dst.port[0]=htons(8443);
 q->dst.addr.v.a.addr.addr8[0]=10;q->dst.addr.v.a.addr.addr8[3]=1;memset(q->dst.addr.v.a.mask.addr8,255,4);
 q->nat.addr.type=q->rdr.addr.type=q->route.addr.type=PF_ADDR_NONE;q->onrdomain=q->rtableid=-1;q->flags=TH_SYN;q->flagset=TH_SYN|TH_ACK;
 if(is("plan-label")&&at==1)strcpy(q->label,"arx_management_8");
 if(is("plan-ambiguous")&&at==1)q->dst.port[0]=htons(8444);
 if(is("plan-port-secondary"))q->dst.port[1]=q->dst.port[0];
 if(is("plan-ifnot"))q->ifnot=1;if(is("plan-floating"))q->rule_flag=0;
 if(is("plan-notpass"))q->action=1;if(is("plan-out"))q->direction=PF_OUT;
 if(is("plan-nat"))q->nat.addr.type=PF_ADDR_ADDRMASK;if(is("plan-mask"))q->dst.addr.v.a.mask.addr8[3]=0;
 if(is("plan-range"))q->dst.port_op=1;if(is("plan-table"))q->dst.addr.type=1;
 if(is("plan-rdomain"))q->onrdomain=1;if(is("plan-rtable"))q->rtableid=1;
 if(is("plan-anchor"))strcpy(r->anchor,"other");
}
static void state(struct pfsync_state *s)
{
 memset(s,0,sizeof(*s));strcpy(s->ifname,"em0");s->af=AF_INET;s->proto=IPPROTO_TCP;s->direction=PF_IN;
 s->key[0].af=s->key[1].af=AF_INET;s->key[0].addr[0].addr8[0]=s->key[0].addr[1].addr8[0]=10;
 s->key[0].addr[0].addr8[3]=2;s->key[0].addr[1].addr8[3]=1;s->key[0].port[0]=htons(49152);s->key[0].port[1]=htons(8443);
 s->key[1]=s->key[0];s->anchor=s->nat_rule=htonl(UINT32_MAX);s->src.state=s->dst.state=TCPS_ESTABLISHED;
 /* PF_IN/default rdomain: return-route WIRE=-1, destination STACK=0, both
  * exported in network byte order. Both-zero is not this stock state. */
 s->rtableid[PF_SK_WIRE]=(int32_t)htonl(UINT32_MAX);s->rtableid[PF_SK_STACK]=0;
 if(is("ingress-rtable-zero-zero"))s->rtableid[PF_SK_WIRE]=0;
 if(is("ingress-rtable-zero-minusone")){s->rtableid[PF_SK_WIRE]=0;s->rtableid[PF_SK_STACK]=(int32_t)htonl(UINT32_MAX);}
 if(is("ingress-rtable-minusone-minusone"))s->rtableid[PF_SK_STACK]=(int32_t)htonl(UINT32_MAX);
 if(is("ingress-rtable-one-zero"))s->rtableid[PF_SK_WIRE]=(int32_t)htonl(1);
 if(is("ingress-rtable-minus2-zero"))s->rtableid[PF_SK_WIRE]=(int32_t)htonl(UINT32_MAX-1);
 if(is("ingress-out"))s->direction=PF_OUT;if(is("ingress-if"))strcpy(s->ifname,"em1");
 if(is("ingress-rule"))s->rule=htonl(2);if(is("ingress-anchor"))s->anchor=0;
 if(is("ingress-nat"))s->key[1].addr[0].addr8[3]=3;if(is("ingress-rdomain"))s->key[0].rdomain=htons(1);
 if(is("ingress-rtable"))s->rtableid[1]=htonl(1);if(is("ingress-half"))s->dst.state=0;
 if(is("ingress-sloppy"))s->state_flags=htons(PFSTATE_SLOPPY);
 if(is("ingress-reversed")){s->key[0].port[0]=htons(8443);s->key[0].port[1]=htons(49152);}
}
int arx_guardian_apply_plan_current(const struct arx_guardian_apply_plan *p){call();return is("plan-review-foreign") || p!=(const struct arx_guardian_apply_plan *)&f ? -1:0;}
int arx_guardian_activation_current(struct arx_guardian_activation *p){call();CHECK(p==(struct arx_guardian_activation *)&f);return 0;}
int arxl_ioctl(int fd,unsigned long op,...)
{
 va_list a;void *p;call();CHECK(fd==20);va_start(a,op);p=va_arg(a,void *);va_end(a);
 if(op==DIOCGETRULES){struct pfioc_rule *r=p;CHECK(!r->ticket&&!r->anchor[0]);r->ticket=22;r->nr=is("plan-count")?4:3;f.at=0;return 0;}
 if(op==DIOCGETRULE){struct pfioc_rule *r=p;if(r->ticket==11){f.original++;errno=is("plan-drift")&&f.original==2 ? EBUSY : ENOENT;return -1;}
 CHECK(r->ticket==22);if(f.at==3){errno=ENOENT;return -1;}rule(r,f.at++);return 0;}
 if(op==DIOCXEND){CHECK(*(uint32_t *)p==22&&++f.ends<=(is("plan-two-phase")?2:1));return is("plan-end")||is("plan-review-end")?-1:0;}
 CHECK(op==DIOCGETSTATES);struct pfioc_states *q=p;CHECK(q->ps_len==10001*sizeof(struct pfsync_state));
 state(&q->ps_states[0]);q->ps_len=sizeof(struct pfsync_state);
 if(is("ingress-none"))q->ps_len=0;if(is("ingress-duplicate")){q->ps_states[1]=q->ps_states[0];q->ps_len*=2;}
 if(is("ingress-full"))q->ps_len=10001*sizeof(struct pfsync_state);
 if(is("ingress-count10000"))q->ps_len=10000*sizeof(struct pfsync_state);
 if(is("ingress-misaligned"))q->ps_len++;return is("ingress-ioctl")?-1:0;
}
int arxl_socket(int family,int type,int protocol){call();CHECK(family==AF_INET&&type==(SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK)&&protocol==IPPROTO_TCP);f.sockets++;return 9;}
int arxl_setsockopt(int fd,int l,int o,const void *v,socklen_t n){call();CHECK(fd==9&&l==IPPROTO_IPV6&&o==IPV6_V6ONLY&&n==sizeof(int)&&*(int *)v==1);return 0;}
int arxl_bind(int fd,const struct sockaddr *s,socklen_t n){call();const struct sockaddr_in *a=(const struct sockaddr_in *)s;CHECK(fd==9&&n==sizeof(*a)&&a->sin_family==AF_INET&&a->sin_port==htons(8443)&&((const unsigned char *)&a->sin_addr)[3]==1);f.binds++;return is("listener-bind")?-1:0;}
int arxl_listen(int fd,int n){call();CHECK(fd==9&&n==1);f.listens++;return is("listener-listen")?-1:0;}
int arxl_accept4(int fd,struct sockaddr *a,socklen_t *n,int flags){call();CHECK(fd==9&&!a&&!n&&flags==(SOCK_CLOEXEC|SOCK_NONBLOCK));f.accepts++;if(is("listener-accept-again")){errno=EAGAIN;return -1;}return 4;}
static void metadata(const char *path,struct stat *s){memset(s,0,sizeof(*s));s->st_dev=1;s->st_ino=1;s->st_nlink=1;s->st_size=100;
 s->st_mode=S_IFDIR|0755;
 if(!strcmp(path,"/etc/arxwall")&&is("credentials-parent-mode"))s->st_mode=S_IFDIR|0700;
 if(!strcmp(path,"/etc/arxwall/confirmation")&&!is("credentials-directory-mode"))s->st_mode=S_IFDIR|0700;
 if(strstr(path,"confirmation.crt")){s->st_mode=S_IFREG|0444;s->st_ino=5;}
 if(strstr(path,"confirmation.key")){s->st_mode=S_IFREG|0400;s->st_ino=6;if(is("credentials-mode"))s->st_mode=S_IFREG|0444;}
 if(strstr(path,"arxwall-lan-verifier"))s->st_mode=S_IFREG|0555;
 if(!strcmp(path,"/dev/null")){s->st_mode=S_IFCHR|0666;s->st_rdev=42;}
}
int arxl_lstat(const char *p,struct stat *s){call();metadata(p,s);return 0;}
int arxl_fstat(int fd,struct stat *s){call();CHECK(fd==5||fd==6||fd==first_stage()-1);metadata(fd==5?"confirmation.crt":fd==6?"confirmation.key":"/dev/null",s);return 0;}
int arxl_open(const char *p,int flags,...){call();if(!strcmp(p,"/dev/null")){CHECK(flags==(O_RDWR|O_NOFOLLOW|O_CLOEXEC));return first_stage()-1;}CHECK(flags==(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));
 if(!strcmp(p,"/etc/arxwall/confirmation/confirmation.crt"))return 5;
 CHECK(!strcmp(p,"/etc/arxwall/confirmation/confirmation.key"));return 6;}
int arxl_close(int fd){call();CHECK(fd>=0);f.closes++;return is("close-error")?-1:0;}
struct passwd *arxl_getpwnam(const char *s){call();CHECK(!strcmp(s,"_arxverify"));return &f.pw;}
struct passwd *arxl_getpwuid(uid_t u){call();CHECK(u==5003);return &f.pw;}
struct group *arxl_getgrnam(const char *s){call();CHECK(!strcmp(s,"_arxverify"));return &f.gr;}
struct group *arxl_getgrgid(gid_t g){call();CHECK(g==5004);return &f.gr;}
int arxl_sigaction(int n,const struct sigaction *a,struct sigaction *o){call();CHECK(n==SIGCHLD||n==SIGTERM||n==SIGINT||n==SIGPIPE);if(o){memset(o,0,sizeof(*o));o->sa_handler=SIG_DFL;}else CHECK(a&&a->sa_handler==SIG_DFL);return 0;}
pid_t arxl_fork(void){call();f.forks++;return !strncmp(f.mode,"child",5)?0:is("birth-error")?-1:7009;}
int arxl_fcntl(int fd,int op,...){call();if(op==F_GETFL)return (fd==5||fd==6)?O_RDONLY:O_RDWR|O_NONBLOCK;if(op==F_GETFD)return is("child-cloexec")?FD_CLOEXEC:0;
 CHECK(op==F_DUPFD_CLOEXEC);va_list a;va_start(a,op);int n=va_arg(a,int);va_end(a);CHECK(n==7&&fd>=3&&(fd<=6||fd==first_stage()-1));
 if(f.file_limit && f.stage+1>=f.file_limit){errno=EMFILE;return -1;}
 return ++f.stage;}
int arxl_dup2(int source,int target){call();CHECK(source>=first_stage()&&source<=first_stage()+4&&target>=0&&target<=6&&!f.duplicated[target]);f.duplicated[target]=source;f.dups++;return is("child-dup")?-1:target;}
int arxl_closefrom(int n){call();CHECK(n==7&&f.dups==7);
 for(int i=0;i<7;i++)CHECK(f.duplicated[i]==first_stage()+(i<3?4:i-3));
 f.after_closefrom=1;return is("child-closefrom")?-1:0;}
int arxl_chdir(const char *p){call();CHECK(!strcmp(p,"/var/empty"));return 0;}mode_t arxl_umask(mode_t m){call();CHECK(m==077);return 0;}
int arxl_setrlimit(int n,const struct rlimit *r){call();rlim_t wanted=n==RLIMIT_CPU?5:n==RLIMIT_DATA?512U*1024U*1024U:n==RLIMIT_NOFILE?32:n==RLIMIT_NPROC?16:0;CHECK(r->rlim_cur==wanted&&r->rlim_max==wanted);
 if(n==RLIMIT_NOFILE){
  CHECK(!f.file_limit&&!f.drop);
  if(is("child-limit"))return -1;
  f.file_limit=(int)wanted;
 }
 return 0;}
int arxl_sigemptyset(sigset_t *p){call();memset(p,0,sizeof(*p));return 0;}int arxl_sigprocmask(int n,const sigset_t *p,sigset_t *o){call();CHECK(n==SIG_SETMASK&&p&&!o);return 0;}
int arxl_setgroups(int n,const gid_t *g){call();CHECK(f.after_closefrom&&f.file_limit==32&&!f.drop&&!n&&!g);f.drop=1;return 0;}
int arxl_setresgid(gid_t r,gid_t e,gid_t s){call();CHECK(f.drop==1&&r==5004&&e==r&&s==r);f.drop=2;return 0;}
int arxl_setresuid(uid_t r,uid_t e,uid_t s){call();CHECK(f.drop==2&&r==5003&&e==r&&s==r);f.drop=3;return is("child-drop")?-1:0;}
int arxl_getgroups(int n,gid_t *g){call();CHECK(f.drop==3&&!n&&!g);return 0;}
int arxl_getresgid(gid_t *r,gid_t *e,gid_t *s){call();*r=*e=*s=5004;return 0;}
int arxl_getresuid(uid_t *r,uid_t *e,uid_t *s){call();*r=*e=*s=5003;return 0;}
int arxl_unveil(const char *p,const char *m){static const char *paths[]={"/usr/local/libexec/arxwall-lan-verifier","/usr/libexec/ld.so","/usr/lib","/var/empty"};static const char *modes[]={"x","rx","r","r"};call();CHECK(f.drop==3&&f.unveils<5);if(f.unveils<4)CHECK(p&&m&&!strcmp(p,paths[f.unveils])&&!strcmp(m,modes[f.unveils]));else CHECK(!p&&!m);f.unveils++;return 0;}
int arxl_pledge(const char *p,const char *e){call();CHECK(f.unveils==5&&!strcmp(p,"stdio rpath prot_exec exec")&&!strcmp(e,"stdio rpath prot_exec"));return 0;}
int arxl_execve(const char *p,char *const a[],char *const e[]){call();CHECK(!strcmp(p,"/usr/local/libexec/arxwall-lan-verifier")&&!strcmp(a[0],p)&&!a[1]&&e[0]&&!strcmp(e[4],"GOMEMLIMIT=134217728")&&!e[5]);f.execed=1;return -1;}
_Noreturn void arxl_exit(int n){call();CHECK(n==78);f.exited=1;longjmp(f.jump,1);}
pid_t arxl_waitpid(pid_t pid,int *s,int options){call();CHECK(pid==7009&&options==WNOHANG);f.waits++;
 if(is("wait-unknown")||is("wait-echild")||is("wait-eintr")){errno=is("wait-eintr")?EINTR:ECHILD;return -1;}
 if(is("wait-pending"))return 0;if(is("wait-wrong"))return pid+1;
 *s=is("wait-nonzero")?256:is("wait-signaled")?SIGTERM:is("wait-stop")?(SIGSTOP<<8)|0177:is("wait-trap")?(SIGTRAP<<8)|0177:0;return pid;}
int arxl_kill(pid_t p,int n){call();CHECK(p==7009&&(n==SIGTERM||n==SIGKILL));f.signals++;return 0;}
int arxl_clock_gettime(clockid_t id,struct timespec *n){call();CHECK(id==CLOCK_MONOTONIC);n->tv_sec=12;n->tv_nsec=345;return 0;}
int main(int argc,char **argv)
{
 CHECK(argc==2);f.mode=argv[1];f.stage=first_stage()-1;f.controlfd=is("child-alias")?4:3;f.tcpfd=is("child-alias")?3:4;f.pw.pw_name="_arxverify";f.pw.pw_uid=5003;f.pw.pw_gid=5004;f.pw.pw_dir="/var/empty";f.pw.pw_shell="/sbin/nologin";f.gr.gr_name="_arxverify";f.gr.gr_gid=5004;f.gr.gr_mem=f.members;
 struct arx_guardian_lan_profile p;profile(&p);int result,out=-1;
 if(!strncmp(f.mode,"guard-",6)) {
  int status=91;uint64_t now=92;CHECK(arx_guardian_lan_wait(7009,&status)==-1&&status==91&&!f.waits);
  CHECK(arx_guardian_lan_listener(&p,&out)==-1&&out==-1&&!f.sockets);
  CHECK(arx_guardian_lan_clock(&now)==-1&&now==92);
 } else if(!strncmp(f.mode,"plan-review",11) || is("plan-two-phase")) {
  static unsigned char labels[3][64]={"arx_management_0","arx_management_1","arx_default"};
  result=arx_guardian_lan_plan_review((const struct arx_guardian_apply_plan *)&f,20,11,3,labels,&p);
  CHECK(is("plan-review-end")||is("plan-review-foreign") ? result==-1:result==0);
  unsigned calls=f.calls;CHECK(arx_guardian_lan_plan_review((const struct arx_guardian_apply_plan *)&f,20,11,3,labels,&p)==-1 && f.calls==calls);
  if(is("plan-two-phase"))CHECK(!arx_guardian_lan_plan_candidate((struct arx_guardian_activation *)&f,20,11,3,labels,&p) && f.ends==2 && f.original==4);
  if(is("plan-review-end")){calls=f.calls;CHECK(arx_guardian_lan_plan_candidate((struct arx_guardian_activation *)&f,20,11,3,labels,&p)==-1 && f.calls==calls);}
 } else if(!strncmp(f.mode,"plan",4)) {
  static unsigned char labels[3][64]={"arx_management_0","arx_management_1","arx_default"};
  result=arx_guardian_lan_plan(20,11,3,labels,&p);
  CHECK((is("plan-good")?result==0:result==-1)&&f.ends==1);
  if(!result)CHECK(p.family==4&&p.port==8443&&p.address[3]==1&&p.management_count==2&&p.management_rules[0]==0&&p.management_rules[1]==1);
  unsigned calls=f.calls;CHECK(arx_guardian_lan_plan(20,11,3,labels,&p)==-1&&f.calls==calls);
 } else if(!strncmp(f.mode,"ingress",7)) {
  result=arx_guardian_lan_ingress(20,11,4,&p);CHECK((is("ingress-good")||is("ingress-count10000"))?result==0:result==-1);
 } else if(!strncmp(f.mode,"listener",8)) {
  result=arx_guardian_lan_listener(&p,&out);CHECK(out==9&&f.sockets==1&&f.binds==1);
  CHECK((is("listener-good")||is("listener-accept-again"))?result==0:result==-1);
  if(!result){int accepted=arx_guardian_lan_accept(out);CHECK(is("listener-accept-again")?(accepted==-1&&errno==EAGAIN):accepted==4);CHECK(f.accepts==1);}
  CHECK(!f.closes);CHECK(arx_guardian_lan_close(out)==0&&f.closes==1);
 } else if(!strncmp(f.mode,"credentials",11)) {
  int key=-1;result=arx_guardian_lan_credentials(&out,&key);
  if(is("credentials-parent-mode")||is("credentials-directory-mode"))CHECK(out==-1&&key==-1);
  else CHECK(out==5&&key==6);
  CHECK(!f.closes&& (is("credentials-good")?result==0:result==-1));
 } else if(!strncmp(f.mode,"birth",5)||!strncmp(f.mode,"child",5)) {
  if(!setjmp(f.jump)) { result=(int)arx_guardian_lan_birth(f.controlfd,f.tcpfd,5,6);CHECK(!strncmp(f.mode,"birth",5));CHECK(is("birth-good")?result==7009:result==-1); }
  if(!strncmp(f.mode,"child",5)){CHECK(f.exited);CHECK((is("child-good")||is("child-alias")||is("child-busy"))?f.execed:!f.execed);}
  CHECK(f.forks==1);
 } else if(!strncmp(f.mode,"wait",4)){int s=99;result=arx_guardian_lan_wait(7009,&s);
  int unknown=is("wait-unknown")||is("wait-echild")||is("wait-eintr")||is("wait-wrong")||is("wait-stop")||is("wait-trap");
  CHECK(is("wait-pending")?result==0:unknown?result==-1:result==1);
  if(result==1)CHECK(s==((is("wait-nonzero")||is("wait-signaled"))?1:0));else CHECK(s==99);}
 else if(is("signal")){CHECK(!arx_guardian_lan_signal(7009,1)&&!arx_guardian_lan_signal(7009,2)&&f.signals==2);}
 else if(is("clock")){uint64_t n;CHECK(!arx_guardian_lan_clock(&n)&&n==12000000345ULL);}
 else CHECK(0);
 CHECK(arx_guardian_lan_platform_admission()==-1);return 0;
}
