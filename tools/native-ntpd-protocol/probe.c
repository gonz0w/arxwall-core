/* SPDX-License-Identifier: BSD-3-Clause
 * Independent disposable protocol observer. Not a product privilege boundary.
 * ntpd.h/ntp.h/log.h are unmodified, verified OpenBSD release research inputs.
 */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "ntpd.h"

_Static_assert(sizeof(struct imsg_hdr)==16,"unreviewed imsg ABI");
_Static_assert(sizeof(struct ctl_show_status)==48,"unreviewed ntpd ABI");
_Static_assert(IMSG_CTL_SHOW_STATUS==10,"unreviewed status operation");
#define FRAME (sizeof(struct imsg_hdr)+sizeof(struct ctl_show_status))
static void check(int ok,int line) {
 if (!ok) { fprintf(stderr,"ntpd-protocol assertion line %d\n",line); exit(1); }
}
#define require(ok) check((ok),__LINE__)
static long long now(void) {
 struct timespec t; require(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (long long)t.tv_sec*1000+t.tv_nsec/1000000;
}
static void identity(unsigned expected) {
 uid_t r,e,s; gid_t gr,ge,gs;
 require(!getresuid(&r,&e,&s) && !getresgid(&gr,&ge,&gs) &&
     r==expected && e==r && s==r && gr==r && ge==r && gs==r && !getgroups(0,NULL));
}
static void drop(void) {
 require(!setgroups(0,NULL) && !setresgid(65534,65534,65534) && !setresuid(65534,65534,65534));
 identity(65534);
}
static int wait_fd(int fd,short events,long long deadline) {
 for (;;) {
  long long left=deadline-now(); if (left<=0) return 72;
  struct pollfd p={fd,events,0}; int n=poll(&p,1,(int)left);
  if (n<0 && errno==EINTR) continue;
  if (n<0 || (p.revents&POLLNVAL)) return 71;
  if (!n) return 72;
  return 0;
 }
}
static int decode(const unsigned char *bytes,size_t size,struct ctl_show_status *out) {
 struct imsg_hdr hdr; struct ctl_show_status value;
 if (size!=FRAME) return 71;
 memcpy(&hdr,bytes,sizeof(hdr)); memcpy(&value,bytes+sizeof(hdr),sizeof(value));
 if (hdr.type!=IMSG_CTL_SHOW_STATUS || hdr.len!=FRAME || hdr.peerid || !hdr.pid || hdr.pid>INT_MAX ||
     value.synced>1 || value.constraints>1 || !isfinite(value.clock_offset) ||
     value.valid_peers>value.peercnt || value.valid_sensors>value.sensorcnt ||
     value.peercnt>INT_MAX || value.sensorcnt>INT_MAX || value.constraint_errors>INT_MAX ||
     value.constraint_median<0 || value.constraint_last<0 || value.stratum>NTP_MAXSTRATUM ||
     (value.synced && !value.stratum)) return 71;
 *out=value; return 0; /* Native padding is not interpreted or published. */
}
static int query(int fd,long long deadline,struct ctl_show_status *out) {
 struct imsg_hdr request={.type=IMSG_CTL_SHOW_STATUS,.len=sizeof(request),.pid=(unsigned)getpid()};
 size_t sent=0,used=0; unsigned char data[FRAME+1];
 while (sent<sizeof(request)) {
  int rc=wait_fd(fd,POLLOUT,deadline); if (rc) return rc;
  ssize_t n=send(fd,(unsigned char *)&request+sent,sizeof(request)-sent,MSG_DONTWAIT);
  if (n<0 && (errno==EINTR || errno==EAGAIN)) continue;
  if (n<=0) return 71; sent+=(size_t)n;
 }
 for (;;) {
  int rc=wait_fd(fd,POLLIN,deadline); if (rc) return rc;
  struct iovec io={data+used,sizeof(data)-used}; struct msghdr msg;
  union { struct cmsghdr align; char bytes[CMSG_SPACE(128*sizeof(int))]; } control;
  memset(&msg,0,sizeof(msg)); msg.msg_iov=&io; msg.msg_iovlen=1;
  msg.msg_control=control.bytes; msg.msg_controllen=sizeof(control.bytes);
  ssize_t n=recvmsg(fd,&msg,MSG_DONTWAIT);
  if (n<0 && (errno==EINTR || errno==EAGAIN)) continue;
  /* Never inspect/use a received right. Process exit closes every installed
   * descriptor, including any whose close might block. No accepted facts. */
  if (msg.msg_controllen || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) _exit(71);
  if (n<=0) return 71;
  used+=(size_t)n; if (used>FRAME) return 71;
  if (used==FRAME) {
   rc=decode(data,used,out); if (rc) return rc;
   /* The real server keeps this connection open. Check currently queued extra
    * bytes/rights, not EOF; later packets are outside this finite observation. */
   io.iov_base=data; io.iov_len=1;
   for (;;) {
    msg.msg_controllen=sizeof(control.bytes); msg.msg_flags=0;
    n=recvmsg(fd,&msg,MSG_DONTWAIT);
    if (n<0 && errno==EINTR) { if (now()>=deadline) return 72; continue; }
    break;
   }
   if (n>=0 && (msg.msg_controllen || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)))) _exit(71);
   if (n>0 || (n<0 && errno!=EAGAIN)) return 71;
   return now()<deadline ? 0:72;
  }
 }
}
static int safe_directory(const char *path) {
 struct stat s; return !lstat(path,&s) && S_ISDIR(s.st_mode) && !s.st_uid && !(s.st_mode&0022);
}
static void observe(void) {
 struct stat before,after; uid_t uid; gid_t gid;
 long long deadline=now()+3000;
 require(safe_directory("/") && safe_directory("/var") && safe_directory("/var/run") &&
     !lstat(CTLSOCKET,&before) && S_ISSOCK(before.st_mode) && !before.st_uid && !before.st_gid &&
     (before.st_mode&07777)==0660 && before.st_nlink==1);
 int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0); require(fd==3);
 struct sockaddr_un address; memset(&address,0,sizeof(address)); address.sun_family=AF_UNIX;
 require(strlcpy(address.sun_path,CTLSOCKET,sizeof(address.sun_path))<sizeof(address.sun_path));
 address.sun_len=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(address.sun_path)+1);
 if (connect(fd,(struct sockaddr *)&address,address.sun_len)) {
  require(errno==EINPROGRESS && !wait_fd(fd,POLLOUT,deadline));
  int error; socklen_t size=sizeof(error);
  require(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) && size==sizeof(error) && !error);
 }
 require(!getpeereid(fd,&uid,&gid) && !uid && !gid &&
     !lstat(CTLSOCKET,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino &&
     before.st_mode==after.st_mode && before.st_uid==after.st_uid && before.st_gid==after.st_gid &&
     after.st_nlink==1);
 drop();
 require(!unveil(NULL,NULL) && !pledge("stdio",NULL));
 identity(65534);
 struct ctl_show_status value;
 require(!query(fd,deadline,&value) && !close(fd));
 printf("{\"version\":1,\"identity\":65534,\"groups\":0,\"peer_root_pair\":true,\"locked_unveil_stdio\":true,\"status\":{\"synced\":%s,\"stratum\":%u,\"peers\":%u,\"valid_peers\":%u,\"sensors\":%u,\"valid_sensors\":%u,\"constraints\":%s,\"median_set\":%s,\"constraint_errors\":%u,\"clock_offset_ms\":%.17g}}\n",
     value.synced ? "true":"false",value.stratum,value.peercnt,value.valid_peers,value.sensorcnt,
     value.valid_sensors,value.constraints ? "true":"false",value.constraint_median ? "true":"false",
     value.constraint_errors,value.clock_offset);
}
static void reap(pid_t child,int expected) {
 long long deadline=now()+2000; siginfo_t info; int status;
 for (;;) {
  memset(&info,0,sizeof(info));
  if (waitid(P_PID,child,&info,WEXITED|WNOHANG|WNOWAIT)) { require(errno==EINTR); continue; }
  if (info.si_pid==child) break;
  if (now()>=deadline) { (void)kill(child,SIGKILL); require(0); }
  require(poll(NULL,0,5)>=0 || errno==EINTR);
 }
 require(waitpid(child,&status,WNOHANG)==child && WIFEXITED(status) && WEXITSTATUS(status)==expected);
}
static void selftest(void) {
 drop();
 errno=0; require(setresuid(0,0,0)==-1 && errno==EPERM); identity(65534);
 for (int kind=0;kind<19;kind++) {
  unsigned char frame[FRAME*2+1]; memset(frame,0,sizeof(frame));
  struct imsg_hdr h={.type=IMSG_CTL_SHOW_STATUS,.len=FRAME,.pid=1};
  struct ctl_show_status v={.peercnt=3,.valid_peers=2,.synced=1,.stratum=2};
  size_t size=FRAME; int expected=kind<=1 ? 0:71;
  if (kind==1) { v.synced=0; v.stratum=0; v.clock_offset=-0.001; }
  if (kind==2) h.type=IMSG_CTL_SHOW_ALL;
  if (kind==3) h.len=FRAME-1;
  if (kind==4) h.len=FRAME|0x80000000U;
  if (kind==5) h.peerid=1;
  if (kind==6) h.pid=0;
  if (kind==7) v.synced=2;
  if (kind==8) v.valid_peers=4;
  if (kind==9) v.clock_offset=NAN;
  if (kind==10) v.clock_offset=INFINITY;
  if (kind==11) v.stratum=0;
  if (kind==12) v.constraints=2;
  if (kind==13) v.constraint_median=-1;
  if (kind==14) size--;
  if (kind==15) size=FRAME*2;
  if (kind==16) size=0;
  if (kind==17) { size=0; expected=72; }
  memcpy(frame,&h,sizeof(h)); memcpy(frame+sizeof(h),&v,sizeof(v));
  if (kind==15) memcpy(frame+FRAME,frame,FRAME);
  int pair[2]; require(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
  if (size) {
   struct iovec io={frame,size}; struct msghdr msg; memset(&msg,0,sizeof(msg));
   msg.msg_iov=&io; msg.msg_iovlen=1;
   union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
   if (kind==18) {
    memset(&control,0,sizeof(control)); msg.msg_control=control.bytes; msg.msg_controllen=sizeof(control.bytes);
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg); c->cmsg_len=CMSG_LEN(sizeof(int));
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; memcpy(CMSG_DATA(c),&pair[1],sizeof(int));
   }
   require(sendmsg(pair[0],&msg,0)==(ssize_t)size);
  }
  if (kind!=17) require(!shutdown(pair[0],SHUT_WR));
  pid_t child=fork(); require(child!=-1);
  if (!child) {
   require(!close(pair[0]) && !unveil(NULL,NULL) && !pledge("stdio recvfd",NULL));
   struct ctl_show_status value;
   int rc=query(pair[1],now()+200,&value);
   require(!close(pair[1])); _exit(rc);
  }
  require(!close(pair[1]));
  struct imsg_hdr request; size_t read_bytes=0;
  while (read_bytes<sizeof(request)) {
   require(!wait_fd(pair[0],POLLIN,now()+1000));
   ssize_t n=read(pair[0],(char *)&request+read_bytes,sizeof(request)-read_bytes);
   if (n<0 && (errno==EINTR || errno==EAGAIN)) continue;
   require(n>0); read_bytes+=(size_t)n;
  }
  require(request.type==IMSG_CTL_SHOW_STATUS && request.len==sizeof(request) && !request.peerid && request.pid==(unsigned)child);
  reap(child,expected); require(!close(pair[0]));
 }
 puts("{\"version\":1,\"transport_cases\":19,\"fixed_request_checked\":true,\"actual_right_send\":true,\"owned_children_reaped\":true,\"privilege_regain_denied\":true}");
}
int main(int argc,char **argv) {
 if (argc!=2 || getuid() || geteuid() || getgid() || getegid() ||
     (strcmp(argv[1],"observe") && strcmp(argv[1],"selftest"))) return 1;
 closefrom(3); require(!setgroups(0,NULL)); identity(0);
 struct utsname profile; require(!uname(&profile) && !strcmp(profile.sysname,"OpenBSD") &&
     !strcmp(profile.release,"7.9") && !strcmp(profile.machine,"amd64"));
 struct rlimit files={128,128},core={0,0};
 require(!setrlimit(RLIMIT_NOFILE,&files) && !setrlimit(RLIMIT_CORE,&core));
 struct sigaction action; sigset_t mask; memset(&action,0,sizeof(action)); action.sa_handler=SIG_DFL;
 require(!sigemptyset(&action.sa_mask) && !sigemptyset(&mask) && !sigprocmask(SIG_SETMASK,&mask,NULL) &&
     !sigaction(SIGCHLD,&action,NULL) && !sigaction(SIGTERM,&action,NULL));
 action.sa_handler=SIG_IGN; require(!sigaction(SIGPIPE,&action,NULL));
 if (!strcmp(argv[1],"selftest")) selftest(); else observe();
 return 0;
}
