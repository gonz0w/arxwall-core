/* SPDX-License-Identifier: BSD-3-Clause
 * Disposable authority/command-bound research. Never a product health helper.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CAP 65536
static void check(int ok, int line) {
 if (!ok) { fprintf(stderr,"ntpd-research assertion line %d\n",line); exit(1); }
}
#define require(ok) check((ok),__LINE__)
static long long now(void) {
 struct timespec t;
 require(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (long long)t.tv_sec*1000+t.tv_nsec/1000000;
}
struct result {
 const char *status;
 int code, signal;
 size_t size[2];
 unsigned char data[2][CAP];
 int cleaned;
};
static void drop(void) {
 require(!setgroups(0,NULL) && !setresgid(65534,65534,65534) &&
     !setresuid(65534,65534,65534));
}
static void identity(int expected) {
 uid_t r,e,s; gid_t gr,ge,gs;
 require(!getresuid(&r,&e,&s) && !getresgid(&gr,&ge,&gs) &&
     r == (uid_t)expected && e == r && s == r && gr == r && ge == r && gs == r &&
     !getgroups(0,NULL));
}
static void emit_hex(const unsigned char *data,size_t size) {
 for (size_t i=0;i<size;i++) printf("%02x",data[i]);
}
/* All fixture behaviors are compiled here. No executable/path/argv selector. */
static void fixture(int kind) {
 char block[4096];
 memset(block,'x',sizeof(block));
 if (kind == 1) { require(write(1,"synthetic status\n",17) == 17); _exit(71); }
 if (kind == 2 || kind == 3) {
  for (;;) { ssize_t n=write(kind == 2 ? 1 : 2,block,sizeof(block)); if (n<0) _exit(1); }
 }
 if (kind == 4) { for (;;) pause(); }
 if (kind == 5) {
  pid_t child=fork(); require(child != -1);
  if (!child) { for (;;) pause(); }
  _exit(0); /* Output-holding descendant, kept in the owned command group. */
 }
 if (kind == 6) { require(write(1,"{invalid}\n",10) == 10); _exit(0); }
 if (kind == 7) {
  for (int fd=1;fd<=2;fd++) for (int i=0;i<8;i++)
   require(write(fd,block,sizeof(block)) == (ssize_t)sizeof(block));
 }
 if (kind == 8) { require(!kill(getpid(),SIGTERM)); _exit(1); }
 _exit(0);
}

static int group_count(pid_t group) {
 struct kinfo_proc rows[64];
 int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_PGRP,group,sizeof(rows[0]),64};
 size_t size=sizeof(rows);
 require(!sysctl(mib,6,rows,&size,NULL,0) && size<sizeof(rows) && !(size%sizeof(rows[0])));
 for (size_t i=0;i<size/sizeof(rows[0]);i++) require(rows[i].p__pgid == group && rows[i].p_pid>0);
 return (int)(size/sizeof(rows[0]));
}

static struct result capture(int kind,int budget) {
 struct result result={.status="completed",.code=-1};
 int pipes[2][2],fd[2],eof[2]={0,0},done=0,status;
 siginfo_t info;
 long long deadline=now()+budget;
 require(!pipe2(pipes[0],O_CLOEXEC) && !pipe2(pipes[1],O_CLOEXEC));
 pid_t child=fork(); require(child != -1);
 if (!child) {
  require(!setpgid(0,0));
  int null=open("/dev/null",O_RDONLY|O_CLOEXEC); require(null != -1);
  require(dup2(null,0) == 0 && dup2(pipes[0][1],1) == 1 && dup2(pipes[1][1],2) == 2);
  closefrom(3);
  if (kind >= 0) fixture(kind);
  char *const args[]={"/usr/sbin/ntpctl","-s","status",NULL};
  char *const env[]={"PATH=/bin:/sbin:/usr/bin:/usr/sbin","LANG=C","LC_ALL=C",NULL};
  execve(args[0],args,env); _exit(127);
 }
 /* Parent and child establish the same group; only the owned unreaped PID
  * authorizes group cleanup. Never signal an observed daemon or discovered ID. */
 if (setpgid(child,child)) require(errno == EACCES);
 for (int i=0;i<2;i++) {
  require(!close(pipes[i][1])); fd[i]=pipes[i][0];
  require(!fcntl(fd[i],F_SETFL,O_NONBLOCK));
 }
 for (;;) {
  int limited=0;
  for (int i=0;i<2;i++) if (!eof[i]) {
   unsigned char block[4096];
   ssize_t n=read(fd[i],block,sizeof(block));
   if (!n) { eof[i]=1; require(!close(fd[i])); fd[i]=-1; }
   else if (n>0) {
    if (result.size[0]+result.size[1]+(size_t)n>CAP) { limited=1; break; }
    memcpy(result.data[i]+result.size[i],block,(size_t)n); result.size[i]+=(size_t)n;
   } else require(errno == EAGAIN || errno == EINTR);
  }
  if (limited) { result.status="limit"; break; }
  memset(&info,0,sizeof(info));
  if (waitid(P_PID,child,&info,WEXITED|WNOHANG|WNOWAIT)) {
   require(errno == EINTR); continue;
  }
  done=info.si_pid == child;
  if (now()>=deadline) { result.status="timeout"; break; }
  if (done && eof[0] && eof[1]) break;
  struct pollfd events[2]={{fd[0],POLLIN,0},{fd[1],POLLIN,0}};
  if (poll(events,2,10)<0) require(errno == EINTR);
 }
 /* Keep the child unreaped until group cleanup; PID reuse cannot redirect it. */
 require(!kill(-child,SIGKILL) || errno == ESRCH);
 deadline=now()+2000;
 for (;;) {
  for (int i=0;i<2;i++) if (!eof[i]) {
   unsigned char discard[4096]; ssize_t n=read(fd[i],discard,sizeof(discard));
   if (!n) { eof[i]=1; require(!close(fd[i])); fd[i]=-1; }
   else if (n<0) require(errno == EAGAIN || errno == EINTR);
  }
  memset(&info,0,sizeof(info));
  if (waitid(P_PID,child,&info,WEXITED|WNOHANG|WNOWAIT)) {
   require(errno == EINTR); continue;
  }
  if (info.si_pid == child && eof[0] && eof[1]) break;
  require(now()<deadline);
  if (poll(NULL,0,5)<0) require(errno == EINTR);
 }
 require(waitpid(child,&status,WNOHANG) == child);
 /* EOF/reaping do not alone establish that an orphaned fixture has disappeared.
  * Corroborate complete native absence of this owned group within the SAME
  * cleanup deadline. After reaping, this numeric ID is observation-only. */
 while (group_count(child)) {
  require(now()<deadline);
  if (poll(NULL,0,5)<0) require(errno == EINTR);
 }
 require(now()<deadline);
 if (WIFEXITED(status)) result.code=WEXITSTATUS(status);
 else if (WIFSIGNALED(status)) result.signal=WTERMSIG(status);
 else require(0);
 result.cleaned=1;
 return result;
}

static int safe_directory(const char *path) {
 struct stat s;
 return !lstat(path,&s) && S_ISDIR(s.st_mode) && !s.st_uid && !(s.st_mode&0022);
}
static void endpoint(void) {
 struct stat s;
 int present=0;
 if (!lstat("/var/run/ntpd.sock",&s)) { require(S_ISSOCK(s.st_mode)); present=1; }
 else require(errno == ENOENT);
 printf("\"socket\":{\"present\":%s,\"safe_ancestry\":%s,\"uid\":%lld,\"gid\":%lld,\"mode\":%u,\"device\":%llu,\"inode\":%llu},",
     present ? "true":"false",safe_directory("/") && safe_directory("/var") && safe_directory("/var/run") ? "true":"false",
     present ? (long long)s.st_uid:-1,present ? (long long)s.st_gid:-1,
     present ? (unsigned)(s.st_mode&07777):0,present ? (unsigned long long)s.st_dev:0,
     present ? (unsigned long long)s.st_ino:0);
 int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
 require(fd>=0);
 struct sockaddr_un address;
 memset(&address,0,sizeof(address)); address.sun_family=AF_UNIX;
 require(strlcpy(address.sun_path,"/var/run/ntpd.sock",sizeof(address.sun_path))<sizeof(address.sun_path));
 address.sun_len=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(address.sun_path)+1);
 int error=0;
 if (connect(fd,(struct sockaddr *)&address,address.sun_len)) {
  error=errno;
  if (error == EINPROGRESS) {
   struct pollfd event={fd,POLLOUT,0}; int ready;
   long long deadline=now()+3000;
   for (;;) {
    long long left=deadline-now();
    if (left<=0) { error=ETIMEDOUT; break; }
    ready=poll(&event,1,(int)left);
    if (ready<0 && errno == EINTR) continue;
    require(ready>=0);
    if (!ready) { error=ETIMEDOUT; break; }
    socklen_t size=sizeof(error);
    require(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) && size == sizeof(error));
    break;
   }
  }
 }
 const char *outcome=error == 0 ? "connected":error == ENOENT ? "absent":
     error == EACCES || error == EPERM ? "denied":error == ECONNREFUSED ? "refused":"other-error";
 uid_t uid=0; gid_t gid=0;
 int peer=error == 0 && !getpeereid(fd,&uid,&gid);
 printf("\"connection\":{\"outcome\":\"%s\",\"errno\":%d,\"peer_observed\":%s,\"peer_uid\":%lld,\"peer_gid\":%lld},",
     outcome,error,peer ? "true":"false",peer ? (long long)uid:-1,peer ? (long long)gid:-1);
 require(!close(fd));
}

int main(int argc,char **argv) {
 if (argc != 2 || getuid() || geteuid() || getgid() || getegid() ||
     (strcmp(argv[1],"root") && strcmp(argv[1],"collector") && strcmp(argv[1],"selftest"))) return 1;
 closefrom(3);
 struct sigaction action; sigset_t mask;
 memset(&action,0,sizeof(action)); action.sa_handler=SIG_DFL;
 require(!sigemptyset(&action.sa_mask) && !sigemptyset(&mask) &&
     !sigprocmask(SIG_SETMASK,&mask,NULL) && !sigaction(SIGCHLD,&action,NULL) &&
     !sigaction(SIGTERM,&action,NULL) && !sigaction(SIGINT,&action,NULL) &&
     !sigaction(SIGPIPE,&action,NULL) && !sigaction(SIGHUP,&action,NULL));
 require(!setgroups(0,NULL)); identity(0);
 if (strcmp(argv[1],"root")) { drop(); identity(65534); }
 if (!strcmp(argv[1],"selftest")) {
  for (int kind=0;kind<=8;kind++) {
   struct result r=capture(kind,200);
   const char *expected=kind == 2 || kind == 3 ? "limit":kind == 4 || kind == 5 ? "timeout":"completed";
   require(!strcmp(r.status,expected) && r.cleaned);
   if (!strcmp(expected,"completed")) {
    require(kind == 8 ? r.signal == SIGTERM:r.code == (kind == 1 ? 71:0) && !r.signal);
    if (kind == 7) require(r.size[0] == 32768 && r.size[1] == 32768);
   }
  }
  puts("{\"version\":1,\"fixed_cases\":9,\"combined_cap\":65536,\"deadline_ms\":200,\"cleanup_ms\":2000,\"owned_cleanup\":true,\"native_owned_group_absence\":true}");
  return 0;
 }
 struct stat program;
 require(safe_directory("/usr") && safe_directory("/usr/sbin") &&
     !lstat("/usr/sbin/ntpctl",&program) && S_ISREG(program.st_mode) &&
     !program.st_uid && !(program.st_mode&06022));
 printf("{\"version\":1,\"identity\":%u,\"supplementary_groups\":0,",(unsigned)getuid());
 endpoint();
 struct result r=capture(-1,3000);
 printf("\"command\":{\"status\":\"%s\",\"exit\":%d,\"signal\":%d,\"stdout_hex\":\"",r.status,r.code,r.signal);
 emit_hex(r.data[0],r.size[0]); printf("\",\"stderr_hex\":\""); emit_hex(r.data[1],r.size[1]);
 printf("\",\"owned_cleanup\":%s}}\n",r.cleaned ? "true":"false");
 return 0;
}
