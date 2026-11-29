/* SPDX-License-Identifier: BSD-3-Clause */
/*8.0 closure expectations fixed before source edits, NOT RUN. Public retained
 * frame read is real; EVERY account/FD/process/signal/confinement/time leaf is
 * intercepted. Exact-PID stops/traps never reap or publish compiler DATA. */
/* Admitted-target build: ARX_COMPILER_TEST, forced include
 * tests/compiler-test-ops.h for this file and compiler.c. Private-history mode
 * additionally defines ARX_COMPILER_ATTEMPTS_FIXTURE and compiles this file only
 * (it includes compiler.c). Added modes: guard-{79,current,uid,euid,gid,egid,
 * system,machine,uname}, wait-{stop,trap,eintr,signaled}; private-history modes
 * unknown-{stop,trap,wrong,eintr}. Existing wrong/error/terminal cases stay.
 * This is not an integrated or executed native test gate. */
#include "../compiler.h"
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#ifdef ARX_COMPILER_ATTEMPTS_FIXTURE
/* Same translation unit solely to inspect immutable private history. No test
 * registration/constructor/export is added to the production API. */
#include "../compiler.c"
#endif
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"compiler fixture line %d\n",__LINE__);exit(1); } } while(0)
static struct {
 const char *mode;
 int calls,closes[32],live[32],born,reaped,waits,signals,terminated,input_end;
 int child_drop,unveils,pledged,execed,exited,dup_targets,send_calls,recv_calls;
 uint64_t ticks;
 pid_t expected_child;
 size_t sent,read_at,output_size,request_size;
 unsigned char original[12000],request[12000],output[12001];
 struct passwd user;
 struct group group;
 char *members[1];
 jmp_buf escape;
} f;
static int is(const char *s) { return !strcmp(f.mode,s); }
static void call(void) { CHECK(++f.calls<10000); }
#ifndef ARX_COMPILER_REAL_ADMISSION
int arx_guardian_compiler_admission(void) { return is("admission") ? -1 : 0; }
#endif
uid_t arxc_getuid(void) { call();return is("guard-uid")?1:0; }
uid_t arxc_geteuid(void) { call();return is("guard-euid")?1:0; }
gid_t arxc_getgid(void) { call();return is("guard-gid")?1:0; }
gid_t arxc_getegid(void) { call();return is("guard-egid")?1:0; }
int arxc_uname(struct utsname *p) { call();memset(p,0,sizeof(*p));strcpy(p->sysname,is("guard-system")?"OtherBSD":"OpenBSD");strcpy(p->release,is("guard-79")?"7.9":is("guard-current")?"8.0-current":"8.0");strcpy(p->machine,is("guard-machine")?"arm64":"amd64");return is("guard-uname")?-1:0; }
struct passwd *arxc_getpwnam(const char *s) { call();CHECK(!strcmp(s,"_arxcmp"));return &f.user; }
struct passwd *arxc_getpwuid(uid_t u) { call();CHECK(u==f.user.pw_uid);return &f.user; }
struct group *arxc_getgrnam(const char *s) { call();CHECK(!strcmp(s,"_arxcmp"));return &f.group; }
struct group *arxc_getgrgid(gid_t g) { call();CHECK(g==f.user.pw_gid);return &f.group; }
int arxc_clock_gettime(clockid_t clock,struct timespec *t) {
 call();CHECK(clock==CLOCK_MONOTONIC);
 f.ticks+=is("timeout") ? 1000 : 10;
 if(is("clock-backward") && f.ticks==20) f.ticks=1;
 t->tv_sec=(time_t)(f.ticks/1000);t->tv_nsec=(long)(f.ticks%1000)*1000000;return 0;
}
int arxc_sigaction(int sig,const struct sigaction *a,struct sigaction *out) {
 call();CHECK(sig==SIGCHLD || sig==SIGINT || sig==SIGTERM || sig==SIGPIPE);
 if(out) { CHECK(a==NULL && sig==SIGCHLD);memset(out,0,sizeof(*out));out->sa_handler=SIG_DFL; }
 else CHECK(a && a->sa_handler==SIG_DFL);
 return 0;
}
int arxc_open(const char *path,int flags,...) {
 int fd;call();
 if(!strcmp(path,"/usr/local/libexec/arxwall-policy-compiler")) { CHECK(flags==(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));fd=is("low-fd") ? 0 : 10; }
 else { CHECK(!strcmp(path,"/dev/null") && flags==(O_RDWR|O_NOFOLLOW|O_CLOEXEC));fd=13; }
 CHECK(!f.live[fd] && !f.closes[fd]);f.live[fd]=1;return fd;
}
static void metadata(int file,struct stat *s) {
 memset(s,0,sizeof(*s));s->st_dev=1;s->st_ino=(ino_t)file;s->st_nlink=1;
 s->st_mode=file==10 ? S_IFREG|0555 : file==13 ? S_IFCHR|0666 : S_IFDIR|0755;
 s->st_size=file==10 ? 1000000 : 0;s->st_rdev=42;
 if(is("bad-program") && file==10) s->st_nlink=2;
 if(is("null-kind") && file==13) s->st_mode=S_IFREG|0600;
}
int arxc_lstat(const char *path,struct stat *s) {
 call();
 if(!strcmp(path,"/usr/local/libexec/arxwall-policy-compiler")) metadata(10,s);
 else if(!strcmp(path,"/dev/null")) metadata(13,s);
 else { CHECK(!strcmp(path,"/") || !strcmp(path,"/usr") || !strcmp(path,"/usr/local") || !strcmp(path,"/usr/local/libexec") || !strcmp(path,"/var") || !strcmp(path,"/var/empty"));metadata(1,s); }
 return 0;
}
int arxc_fstat(int fd,struct stat *s) { call();CHECK((fd==10 || fd==13) && f.live[fd]);metadata(fd,s);return 0; }
int arxc_socketpair(int family,int kind,int proto,int p[2]) {
 call();CHECK(family==AF_UNIX && kind==(SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK) && proto==0);
 if(is("pair-error")) return -1;
 p[0]=11;p[1]=is("pair-alias") ? 11 : 12;f.live[11]=1;if(p[1]==12)f.live[12]=1;return 0;
}
int arxc_close(int fd) {
 call();CHECK(fd>=0 && fd<32 && f.live[fd] && !f.closes[fd]);f.closes[fd]++;f.live[fd]=0;
 return is("close-error") && fd==12 ? -1 : 0;
}
pid_t arxc_fork(void) { call();f.born++;return is("fork-error") ? -1 : !strncmp(f.mode,"child",5) ? 0 : f.expected_child; }
int arxc_fcntl(int fd,int cmd,...) {
 va_list ap;int n;call();CHECK(fd==12 && f.live[fd]);
 if(cmd==F_GETFL) return O_RDWR|O_NONBLOCK;
 CHECK(cmd==F_SETFL);va_start(ap,cmd);n=va_arg(ap,int);va_end(ap);CHECK(n==O_RDWR);return 0;
}
int arxc_dup2(int fd,int target) { call();CHECK((target==0 || target==1) ? fd==12 : target==2 && fd==13);f.dup_targets|=1<<target;return target; }
int arxc_closefrom(int fd) { call();CHECK(fd==3 && f.dup_targets==7);return is("child-closefrom-error") ? -1 : 0; }
int arxc_chdir(const char *s) { call();CHECK(!strcmp(s,"/var/empty"));return 0; }
mode_t arxc_umask(mode_t mask) { call();CHECK(mask==077);return 0; }
int arxc_setrlimit(int type,const struct rlimit *v) {
 rlim_t n;call();
 if(type==RLIMIT_CPU)n=5;else if(type==RLIMIT_DATA)n=512U*1024U*1024U;else if(type==RLIMIT_NOFILE)n=32;
 else if(type==RLIMIT_NPROC)n=16;else { CHECK(type==RLIMIT_CORE || type==RLIMIT_FSIZE);n=0; }
 CHECK(v->rlim_cur==n && v->rlim_max==n);return 0;
}
int arxc_sigemptyset(sigset_t *s) { call();memset(s,0,sizeof(*s));return 0; }
int arxc_sigprocmask(int how,const sigset_t *s,sigset_t *old) { call();CHECK(how==SIG_SETMASK && s && !old);return 0; }
int arxc_setgroups(int n,const gid_t *g) { call();CHECK(!n && !g && !f.child_drop);f.child_drop=1;return 0; }
int arxc_setresgid(gid_t r,gid_t e,gid_t s) { call();CHECK(r==5002 && e==5002 && s==5002 && f.child_drop==1);f.child_drop=2;return 0; }
int arxc_setresuid(uid_t r,uid_t e,uid_t s) { call();CHECK(r==5001 && e==5001 && s==5001 && f.child_drop==2);if(is("child-drop-error"))return -1;f.child_drop=3;return 0; }
int arxc_getgroups(int n,gid_t *g) { call();CHECK(!n && !g && f.child_drop==3);return 0; }
int arxc_getresgid(gid_t *r,gid_t *e,gid_t *s) { call();CHECK(f.child_drop==3);*r=*e=*s=5002;return 0; }
int arxc_getresuid(uid_t *r,uid_t *e,uid_t *s) { call();CHECK(f.child_drop==3);*r=*e=*s=5001;return 0; }
int arxc_unveil(const char *path,const char *mode) {
 static const char *const paths[]={"/usr/local/libexec/arxwall-policy-compiler","/usr/libexec/ld.so","/usr/lib","/var/empty"};
 static const char *const modes[]={"x","rx","r","r"};
 call();CHECK(f.child_drop==3 && f.unveils<5);
 if(f.unveils<4) CHECK(path && mode && !strcmp(path,paths[f.unveils]) && !strcmp(mode,modes[f.unveils]));
 else CHECK(!path && !mode);
 f.unveils++;return is("child-unveil-error") && f.unveils==2 ? -1 : 0;
}
int arxc_pledge(const char *p,const char *e) { call();CHECK(f.unveils==5 && !strcmp(p,"stdio rpath prot_exec exec") && !strcmp(e,"stdio rpath prot_exec"));f.pledged=1;return 0; }
int arxc_execve(const char *path,char *const args[],char *const env[]) {
 static const char *const expected[]={"LANG=C","LC_ALL=C","TZ=UTC","GOMAXPROCS=2","GOMEMLIMIT=134217728"};
 call();CHECK(f.pledged && !strcmp(path,"/usr/local/libexec/arxwall-policy-compiler") && !strcmp(args[0],path) && !args[1]);
 for(int i=0;i<5;i++) { CHECK(env[i] && !strcmp(env[i],expected[i])); }
 CHECK(!env[5]);
 f.execed=1;if(is("child-exec-error"))return -1;longjmp(f.escape,1);
}
_Noreturn void arxc_exit(int status) { call();CHECK(status==78);f.exited=1;longjmp(f.escape,2); }
int arxc_poll(struct pollfd *p,nfds_t n,int timeout) { call();CHECK(n==1 && p[0].fd==11 && f.live[11] && timeout==0);p[0].revents=is("timeout") ? 0 : POLLIN|POLLOUT;return p[0].revents ? 1 : 0; }
ssize_t arxc_send(int fd,const void *p,size_t n,int flags) {
 size_t count=n>19 ? 19 : n;call();CHECK(fd==11 && f.live[11] && flags==MSG_NOSIGNAL && !f.input_end && n && n<=4096 && f.sent+count<=f.request_size);
 CHECK(!memcmp(p,f.original+f.sent,count));f.send_calls++;
 if(is("send-zero"))return 0;if(is("send-error")){errno=EPIPE;return -1;}
 f.sent+=count;return (ssize_t)count;
}
ssize_t arxc_recv(int fd,void *p,size_t n,int flags) {
 size_t count;call();CHECK(fd==11 && f.live[11] && !flags && n && n<=4096);f.recv_calls++;
 if(is("recv-error")){errno=EIO;return -1;}if(is("recv-over"))return (ssize_t)n+1;
 if(f.read_at==f.output_size) { if(f.input_end)return 0;errno=EAGAIN;return -1; }
 count=f.output_size-f.read_at;if(count>n)count=n;if(count>257)count=257;memcpy(p,f.output+f.read_at,count);f.read_at+=count;return (ssize_t)count;
}
int arxc_shutdown(int fd,int how) { call();CHECK(fd==11 && how==SHUT_WR && f.sent==f.request_size && !f.input_end);f.input_end=1;return 0; }
pid_t arxc_waitpid(pid_t child,int *status,int flags) {
 call();CHECK(child==f.expected_child && flags==WNOHANG && !f.reaped);f.waits++;
 if(is("wait-error")||is("wait-eintr")){errno=is("wait-eintr")?EINTR:ECHILD;return -1;}if(is("wait-wrong"))return f.expected_child+1;
 if(is("timeout"))return 0;
 if(!f.input_end && !f.terminated)return 0;
 if(is("wait-stop")||is("wait-trap")){*status=((is("wait-stop")?SIGSTOP:SIGTRAP)<<8)|0177;return child;}
 if(!strcmp(f.mode,"normal") || is("request-alias") || is("release"))CHECK(f.read_at==f.output_size);
 *status=is("wait-nonzero") ? 1<<8 : is("wait-signaled") || f.terminated ? SIGTERM : 0;f.reaped=1;return child;
}
int arxc_kill(pid_t child,int sig) { call();CHECK(child==f.expected_child && !f.reaped && (sig==SIGTERM || sig==SIGKILL));f.signals++;f.terminated=1;return 0; }
static void put(unsigned char *p,uint32_t n) { p[0]=(unsigned char)(n>>24);p[1]=(unsigned char)(n>>16);p[2]=(unsigned char)(n>>8);p[3]=(unsigned char)n; }
static void prepare_fixture(const char *mode)
{
 FILE *file;size_t n;
 memset(&f,0,sizeof(f));f.mode=mode;f.expected_child=7007;
 file=fopen("internal/policycompiler/testdata/initial-baseline.bin","rb");CHECK(file);f.output_size=fread(f.output,1,12000,file);CHECK(!ferror(file) && !fclose(file) && f.output_size==9961);
 n=((size_t)f.output[8]<<24)|((size_t)f.output[9]<<16)|((size_t)f.output[10]<<8)|f.output[11];
 n+=((size_t)f.output[12]<<24)|((size_t)f.output[13]<<16)|((size_t)f.output[14]<<8)|f.output[15];
 CHECK(n+16<sizeof(f.request));memcpy(f.request,"ARXCQ01\n",8);memcpy(f.request+8,f.output+8,8);memcpy(f.request+16,f.output+24,n);f.request_size=n+16;memcpy(f.original,f.request,f.request_size);
 if(!strncmp(mode,"observed-",9)){
  CHECK(n+22<sizeof(f.request));memmove(f.request+20,f.request+16,n);memcpy(f.request,"ARXCQ02\n",8);
  put(f.request+16,2);memcpy(f.request+20+n,"{}",2);f.request_size=n+22;
  if(is("observed-snapshot-cap"))put(f.request+16,65537);
  if(is("observed-trailing"))f.request[f.request_size++]=0;
  memcpy(f.original,f.request,f.request_size);
 }
 f.user.pw_name="_arxcmp";f.user.pw_uid=5001;f.user.pw_gid=5002;f.user.pw_dir="/var/empty";f.user.pw_shell="/sbin/nologin";
 f.group.gr_name="_arxcmp";f.group.gr_gid=5002;f.group.gr_mem=f.members;
 if(is("bad-role-root"))f.user.pw_uid=0;if(is("bad-role-m1"))f.user.pw_uid=32765;
 if(is("bad-role-group"))f.group.gr_gid=5003;if(is("bad-role-home"))f.user.pw_dir="/";
 if(is("output-magic"))f.output[0]^=1;if(is("output-short"))f.output_size--;if(is("output-extra"))f.output[f.output_size++]=0;
 if(is("output-cap"))put(f.output+8,262145);
 if(is("bad-request-magic"))f.request[0]^=1;if(is("bad-request-size"))f.request_size=15;
 if(is("bad-request-cap"))put(f.request+8,262145);if(is("bad-request-trailing"))f.request[f.request_size++]=0;
 }

#ifdef ARX_COMPILER_ATTEMPTS_FIXTURE
static int finish_attempt(const struct arx_guardian_compiler_attempt *a)
{
 int rc=0;
 for(int i=0;i<2000;i++) {rc=arx_guardian_compiler_attempt_step(a);if(rc)break;}
 CHECK(rc!=0);return rc;
}
static void check_data(const struct arx_guardian_compiler_attempt *a)
{
 size_t count=0;
 const unsigned char *out=arx_guardian_compiler_attempt_output(a,&count);
 CHECK(out && count==f.output_size && !memcmp(out,f.output,count));
 CHECK(!arx_guardian_compiler_attempt_current(a));
 CHECK(a->child==f.expected_child && a->fork_result==f.expected_child &&
   a->wait_observed==f.expected_child && a->reaped && a->zero && !a->wait_status);
 for(int i=0;i<FDS;i++) CHECK(a->original_fd[i]==10+i && a->fd[i]==-1 &&
   a->close_attempted[i]==1 && a->close_result[i]==0 && a->close_error[i]==0);
}
static int repeated_attempts(const char *mode)
{
 const struct arx_guardian_compiler_attempt *a=NULL,*b=NULL;
 struct arx_guardian_compiler_attempt kept;
 size_t count,calls;
 if(!strcmp(mode,"two-data")) {
  prepare_fixture("normal");f.expected_child=7100;
  CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&a) && a);
  CHECK(finish_attempt(a)==1);check_data(a);
  CHECK(!arx_guardian_compiler_attempt_release(a));kept=*a;
  CHECK(!arx_guardian_compiler_attempt_output(a,&count) && !count &&
    arx_guardian_compiler_attempt_current(a)==-1 && arx_guardian_compiler_attempt_step(a)==-1);
  prepare_fixture("normal");f.expected_child=7101;
  CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b) && b && b!=a);
  CHECK(finish_attempt(b)==1);check_data(b);
  CHECK(!memcmp(a,&kept,sizeof(kept)) && arx_guardian_compiler_attempt_release(a)==-1);
  CHECK(!arx_guardian_compiler_attempt_release(b) && !memcmp(a,&kept,sizeof(kept)));
 } else if(!strcmp(mode,"failed-safe")) {
  const char *const modes[]={"fork-error","wait-nonzero"};
  for(size_t i=0;i<2;i++) {
   prepare_fixture(modes[i]);
   int rc=arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b);
   CHECK(b && b!=a);if(rc==0) CHECK(finish_attempt(b)==-1);else CHECK(rc==-1);
   CHECK(!arx_guardian_compiler_attempt_output(b,&count) && !count &&
     arx_guardian_compiler_attempt_current(b)==-1);
   if(i) CHECK(b->reaped && b->wait_status==(1<<8));else CHECK(!b->child && b->fork_result==-1);
   CHECK(!arx_guardian_compiler_attempt_release(b));
   if(a) CHECK(!memcmp(a,&kept,sizeof(kept)));
   a=b;kept=*a;
  }
  prepare_fixture("normal");CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b));
  CHECK(b!=a && finish_attempt(b)==1);check_data(b);
  CHECK(!arx_guardian_compiler_attempt_release(b) && !memcmp(a,&kept,sizeof(kept)));
 } else if(!strcmp(mode,"unknown-stop")||!strcmp(mode,"unknown-trap")||!strcmp(mode,"unknown-wrong")||!strcmp(mode,"unknown-eintr")) {
  prepare_fixture(!strcmp(mode,"unknown-stop")?"wait-stop":!strcmp(mode,"unknown-trap")?"wait-trap":!strcmp(mode,"unknown-wrong")?"wait-wrong":"wait-eintr");
  CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&a));
  CHECK(finish_attempt(a)==-1 && a->uncertain && a->phase==UNKNOWN && !a->reaped && !a->zero && !f.reaped);
  CHECK(!arx_guardian_compiler_attempt_output(a,&count)&&!count);kept=*a;calls=(size_t)f.calls;
  CHECK(arx_guardian_compiler_attempt_release(a)==-1 && (size_t)f.calls==calls && !memcmp(a,&kept,sizeof(kept)));
 } else if(!strcmp(mode,"unknown")) {
  prepare_fixture("close-error");CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&a));
  CHECK(finish_attempt(a)==-1 && a->uncertain && a->phase==UNKNOWN);
  kept=*a;calls=(size_t)f.calls;
  CHECK(arx_guardian_compiler_attempt_release(a)==-1);
  CHECK(arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b)==-1 && !b);
  CHECK((size_t)f.calls==calls && !memcmp(a,&kept,sizeof(kept)));
 } else if(!strcmp(mode,"legacy-pinned")) {
  prepare_fixture("normal");CHECK(!arx_guardian_compiler_begin(f.request,f.request_size));
  CHECK(finish_attempt(legacy_owner)==1);check_data(legacy_owner);
  CHECK(!arx_guardian_compiler_release());a=legacy_owner;kept=*a;
  prepare_fixture("normal");CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b));
  CHECK(finish_attempt(b)==1);check_data(b);calls=(size_t)f.calls;
  CHECK(arx_guardian_compiler_current()==-1 && !arx_guardian_compiler_output(&count) && !count &&
    arx_guardian_compiler_step()==-1 && arx_guardian_compiler_release()==-1 &&
    arx_guardian_compiler_begin(f.request,f.request_size)==-1);
  CHECK((size_t)f.calls==calls && !memcmp(a,&kept,sizeof(kept)));
  CHECK(!arx_guardian_compiler_attempt_release(b));
 } else if(!strcmp(mode,"foreign")) {
  prepare_fixture("normal");CHECK(!arx_guardian_compiler_attempt_begin(f.request,f.request_size,&a));
  CHECK(finish_attempt(a)==1);check_data(a);kept=*a;calls=(size_t)f.calls;
  b=&kept; /* A byte-identical caller copy is not the original registered owner. */
  CHECK(arx_guardian_compiler_attempt_current(b)==-1 && arx_guardian_compiler_attempt_step(b)==-1 &&
    arx_guardian_compiler_attempt_release(b)==-1 && !arx_guardian_compiler_attempt_output(b,&count) && !count);
  CHECK(!memcmp(a,&kept,sizeof(kept)) && (size_t)f.calls==calls);
  CHECK(arx_guardian_compiler_attempt_begin(f.request,f.request_size,NULL)==-1);
  CHECK(!arx_guardian_compiler_attempt_release(a));
 } else if(!strcmp(mode,"capacity")) {
  prepare_fixture("normal");
  for(size_t i=0;i<ARX_GUARDIAN_COMPILER_JOBS_MAX;i++) {
   CHECK(arx_guardian_compiler_attempt_begin(NULL,0,&b)==-1 && b && b!=a);
   CHECK(!arx_guardian_compiler_attempt_release(b));
   if(i==0) {a=b;kept=*a;}else CHECK(!memcmp(a,&kept,sizeof(kept)));
  }
  CHECK(jobs_used==ARX_GUARDIAN_COMPILER_JOBS_MAX && f.calls==0);
  CHECK(arx_guardian_compiler_attempt_begin(f.request,f.request_size,&b)==-1 && !b && f.calls==0);
  CHECK(!memcmp(a,&kept,sizeof(kept)));
 } else CHECK(0);
 puts("PASS");return 0;
}
#endif

int main(int argc,char **argv)
{
 size_t n,count;int rc,escape;
 const unsigned char *out;
 CHECK(argc==2);prepare_fixture(argv[1]);
#ifdef ARX_COMPILER_ATTEMPTS_FIXTURE
 return repeated_attempts(argv[1]);
#endif
 escape=setjmp(f.escape);
 if(!escape) {
  rc=arx_guardian_compiler_begin(f.request,f.request_size);
  CHECK(arx_guardian_compiler_output(&count)==NULL && count==0 && arx_guardian_compiler_current()==-1);
  if(is("request-alias"))memset(f.request,0,f.request_size);
  if(rc==0) { n=(size_t)f.calls;CHECK(arx_guardian_compiler_begin(f.original,f.request_size)==-1 && (size_t)f.calls==n);for(int i=0;i<2000;i++) {rc=arx_guardian_compiler_step();if(rc)break;}CHECK(rc!=0); }
  if(is("normal") || is("request-alias") || is("release") || is("observed-normal")) {
   CHECK(rc==1 && f.reaped && f.input_end && !f.signals);
   out=arx_guardian_compiler_output(&count);CHECK(out && count==f.output_size && !memcmp(out,f.output,count) && !arx_guardian_compiler_current());
   for(int i=0;i<32;i++)CHECK(!f.live[i] && f.closes[i]<=1);
   if(is("release")){CHECK(!arx_guardian_compiler_release() && arx_guardian_compiler_release()==-1);CHECK(!arx_guardian_compiler_output(&count) && !count);}
  } else {CHECK(rc==-1 && !arx_guardian_compiler_output(&count) && !count);}
  if(!strncmp(f.mode,"guard-",6))CHECK(!f.born);
  if(is("wait-stop")||is("wait-trap")||is("wait-wrong")||is("wait-eintr")||is("wait-error"))CHECK(!f.reaped);
  n=(size_t)f.calls;CHECK(arx_guardian_compiler_begin(f.original,f.request_size)==-1 && (size_t)f.calls==n);
  if(is("admission")) {
   const struct arx_guardian_compiler_attempt *denied=NULL;
   CHECK(arx_guardian_compiler_attempt_begin(f.original,f.request_size,&denied)==-1 && !denied);
   CHECK(arx_guardian_compiler_attempt_current(denied)==-1 &&
     !arx_guardian_compiler_attempt_output(denied,&count) && !count && f.calls==0);
  }
 } else {
  CHECK(!strncmp(f.mode,"child",5));
  if(is("child"))CHECK(escape==1 && f.execed && !f.exited);
  else CHECK(escape==2 && f.exited);
  if(is("child-drop-error"))CHECK(f.child_drop==2 && !f.unveils && !f.execed);
  if(is("child-closefrom-error"))CHECK(!f.child_drop && !f.unveils && !f.execed);
  if(is("child-unveil-error"))CHECK(f.unveils==2 && !f.pledged && !f.execed);
  if(is("child-exec-error"))CHECK(f.pledged && f.execed);
  CHECK(!arx_guardian_compiler_output(&count) && !count);
 }
 printf("{\"calls\":%d,\"born\":%d,\"reaped\":%d,\"signals\":%d,\"send_calls\":%d,\"recv_calls\":%d,\"child_exec\":%d}\n",f.calls,f.born,f.reaped,f.signals,f.send_calls,f.recv_calls,f.execed);
 return 0;
}
