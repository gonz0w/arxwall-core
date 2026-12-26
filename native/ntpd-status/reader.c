/* SPDX-License-Identifier: BSD-3-Clause
 * Fixed foreground ntpd status reader, ADR 0024. Build with the authenticated
 * OpenBSD 7.9 private headers (original notices retained), static base libc.
 * No runtime arguments, environment selectors, test modes or descriptor handoff.
 */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "ntpd.h"
#ifdef ARX_OBSERVE80
#define READER_RELEASE "8.0"
#define READER_DIR "/usr/local/libexec"
#define OBSERVER_ID 32762
#else
#define READER_RELEASE "7.9"
#define READER_DIR "/usr/libexec"
#define OBSERVER_ID 65534
#endif

_Static_assert(sizeof(struct imsg_hdr) == 16, "unreviewed imsg ABI");
_Static_assert(sizeof(struct ctl_show_status) == 48, "unreviewed ntpd ABI");
_Static_assert(offsetof(struct ctl_show_status, clock_offset) == 16, "unreviewed offset ABI");
_Static_assert(offsetof(struct ctl_show_status, peercnt) == 24, "unreviewed count ABI");
_Static_assert(offsetof(struct ctl_show_status, synced) == 44, "unreviewed predicate ABI");
_Static_assert(IMSG_CTL_SHOW_STATUS == 10 && NTP_MAXSTRATUM == 15, "unreviewed operation");
#define NATIVE_FRAME (sizeof(struct imsg_hdr) + sizeof(struct ctl_show_status))
static const unsigned char request[8] = {'A','X','N','T',1,1,0,0};
static volatile sig_atomic_t stopping;

static void stop(int signo) { (void)signo; stopping = 1; }
static void need(int ok) { if (!ok) _exit(71); }
static long long milliseconds(void) {
 struct timespec t; need(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
 return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int wait_fd(int fd, short events, long long deadline) {
 for (;;) {
  long long left = deadline - milliseconds();
  if (stopping) return 73;
  if (left <= 0) return 72;
  struct pollfd p = {fd, events, 0}; int rc = poll(&p, 1, (int)left);
  if (rc < 0 && errno == EINTR) continue;
  if (rc < 0 || (p.revents & POLLNVAL)) return 71;
  if (!rc) return 72;
  return 0;
 }
}
static int identity(uid_t expected) {
 uid_t r,e,s; gid_t gr,ge,gs;
 return getresuid(&r,&e,&s) == 0 && getresgid(&gr,&ge,&gs) == 0 &&
  r == expected && e == r && s == r && gr == r && ge == r && gs == r && getgroups(0,NULL) == 0;
}
static int profile(void) {
 struct utsname value;
 return uname(&value) == 0 && !strcmp(value.sysname,"OpenBSD") &&
  !strcmp(value.release,READER_RELEASE) && !strcmp(value.machine,"amd64");
}
/* Held no-follow components; caller supplies only compiled absolute paths. */
static int directory(const char *path, gid_t group, mode_t mode) {
 char copy[256]; struct stat s;
 need(path[0] == '/' && strlcpy(copy,path,sizeof(copy)) < sizeof(copy));
 int fd = open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC); need(fd >= 0);
 need(!fstat(fd,&s) && !s.st_uid && S_ISDIR(s.st_mode) && !(s.st_mode&0022));
 char *save = NULL, *part = strtok_r(copy,"/",&save);
 while (part != NULL) {
  need(strcmp(part,".") && strcmp(part,".."));
  int next = openat(fd,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC); need(next >= 0);
  need(!close(fd)); fd = next;
  part = strtok_r(NULL,"/",&save);
  need(!fstat(fd,&s) && S_ISDIR(s.st_mode) && !s.st_uid && !(s.st_mode&07000));
  if (part != NULL || mode == 0) need(!(s.st_mode&0022));
  else need(s.st_gid == group && (s.st_mode&07777) == mode);
 }
 return fd;
}
static void socket_address(struct sockaddr_un *address, const char *path) {
 memset(address,0,sizeof(*address)); address->sun_family = AF_UNIX;
 need(strlcpy(address->sun_path,path,sizeof(address->sun_path)) < sizeof(address->sun_path));
 address->sun_len = (socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(address->sun_path)+1);
}
/* The fixed operator-provisioned image is trusted, not authenticated by argv[0]
 * or an accounting name. This metadata guard does not attest arbitrary root
 * execution; qualification binds the actual built image and static ABI. */
static void image_metadata(void) {
 int dir = directory(READER_DIR,0,0);
 int fd = openat(dir,"arxwall-ntpd-status",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 struct stat s;
 need(fd >= 0 && !fstat(fd,&s) && S_ISREG(s.st_mode) && !s.st_uid && !s.st_gid &&
  s.st_nlink == 1 && (s.st_mode&07777) == 0555 && s.st_size >= 64 && s.st_size <= 8*1024*1024);
 need(!close(fd) && !close(dir));
}
static int native_connect(const char *path, long long deadline) {
 char parent[256]; struct stat before,after; uid_t uid; gid_t gid;
 need(strlcpy(parent,path,sizeof(parent)) < sizeof(parent));
 char *last = strrchr(parent,'/'); need(last != NULL && last != parent); *last = 0;
 int dir = directory(parent,0,0); need(!close(dir));
 need(!lstat(path,&before) && S_ISSOCK(before.st_mode) && !before.st_uid && !before.st_gid &&
  before.st_nlink == 1 && (before.st_mode&07777) == 0660);
 int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0); need(fd >= 0);
 struct sockaddr_un address; socket_address(&address,path);
 if (connect(fd,(struct sockaddr *)&address,address.sun_len)) {
  need(errno == EINPROGRESS && !wait_fd(fd,POLLOUT,deadline));
  int error; socklen_t size = sizeof(error);
  need(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) && size == sizeof(error) && !error);
 }
 need(!getpeereid(fd,&uid,&gid) && !uid && !gid && !lstat(path,&after) &&
  before.st_dev == after.st_dev && before.st_ino == after.st_ino && before.st_mode == after.st_mode &&
  before.st_uid == after.st_uid && before.st_gid == after.st_gid && after.st_nlink == 1);
 return fd;
}
static int listener_bind(const char *path) {
 int dir = directory(path,OBSERVER_ID,0710), root = directory("/",0,0);
 struct stat value; errno = 0;
 need(fstatat(dir,"read.sock",&value,AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT);
 int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0); need(fd >= 0);
 need(!fchdir(dir));
 struct sockaddr_un address; socket_address(&address,"read.sock");
 need(!bind(fd,(struct sockaddr *)&address,address.sun_len));
 need(!fchownat(dir,"read.sock",0,OBSERVER_ID,AT_SYMLINK_NOFOLLOW) && !fchmodat(dir,"read.sock",0660,0));
 need(!fstatat(dir,"read.sock",&value,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(value.st_mode) &&
  !value.st_uid && value.st_gid == OBSERVER_ID && value.st_nlink == 1 && (value.st_mode&07777) == 0660);
 need(!fchdir(root) && !close(root) && !close(dir));
 return fd;
}
static void drop(void) {
 need(!setgroups(0,NULL) && !setresgid(32764,32764,32764) && !setresuid(32764,32764,32764));
 need(identity(32764) && !unveil("/","") && !unveil(NULL,NULL) && !pledge("stdio unix",NULL));
}
/* Every recvmsg provides bounded control space. No received right is ever used;
 * exit closes all installed rights, including a truncated ancillary vector. */
static ssize_t receive(int fd, unsigned char *data, size_t size) {
 struct iovec io = {data,size}; struct msghdr msg;
 union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(16*sizeof(int))]; } control;
 memset(&msg,0,sizeof(msg)); msg.msg_iov = &io; msg.msg_iovlen = 1;
 msg.msg_control = control.bytes; msg.msg_controllen = sizeof(control.bytes);
 ssize_t n = recvmsg(fd,&msg,MSG_DONTWAIT);
 if (n >= 0 && (msg.msg_controllen || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC)))) _exit(71);
 return n;
}
static int quiet(int fd, long long deadline) {
 unsigned char byte;
 for (;;) {
  if (stopping) return 73;
  if (milliseconds() >= deadline) return 72;
  ssize_t n = receive(fd,&byte,1);
  if (n < 0 && errno == EINTR) continue;
  return n < 0 && errno == EAGAIN ? 0 : 71;
 }
}
static int native_decode(const unsigned char *data, size_t size, unsigned char *synced) {
 struct imsg_hdr hdr; struct ctl_show_status v;
 if (size != NATIVE_FRAME) return 71;
 memcpy(&hdr,data,sizeof(hdr)); memcpy(&v,data+sizeof(hdr),sizeof(v));
 if (hdr.type != IMSG_CTL_SHOW_STATUS || hdr.len != NATIVE_FRAME || hdr.peerid || !hdr.pid || hdr.pid > INT_MAX ||
  v.synced > 1 || v.constraints > 1 || !isfinite(v.clock_offset) || v.valid_peers > v.peercnt ||
  v.valid_sensors > v.sensorcnt || v.peercnt > INT_MAX || v.sensorcnt > INT_MAX || v.constraint_errors > INT_MAX ||
  v.constraint_median < 0 || v.constraint_last < 0 || v.stratum > NTP_MAXSTRATUM || (v.synced && !v.stratum)) return 71;
 *synced = v.synced; return 0; /* Never copy padding or any other native fact. */
}
static int send_bytes(int fd, const unsigned char *bytes, size_t size, long long deadline) {
 size_t used = 0;
 while (used < size) {
  int rc = wait_fd(fd,POLLOUT,deadline); if (rc) return rc;
  ssize_t n = send(fd,bytes+used,size-used,MSG_DONTWAIT);
  if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
  if (n <= 0) return 71;
  used += (size_t)n;
 }
 return milliseconds() < deadline && !stopping ? 0 : 72;
}
static int native_read(int fd, long long deadline, unsigned char *synced) {
 int rc = quiet(fd,deadline); if (rc) return rc;
 struct imsg_hdr hdr = {.type=IMSG_CTL_SHOW_STATUS,.len=sizeof(hdr),.pid=(unsigned)getpid()};
 rc = send_bytes(fd,(const unsigned char *)&hdr,sizeof(hdr),deadline); if (rc) return rc;
 unsigned char data[NATIVE_FRAME+1]; size_t used = 0;
 while (used < NATIVE_FRAME) {
  rc = wait_fd(fd,POLLIN,deadline); if (rc) return rc;
  ssize_t n = receive(fd,data+used,sizeof(data)-used);
  if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
  if (n <= 0) return 71;
  used += (size_t)n;
 }
 rc = native_decode(data,used,synced); if (rc) return rc;
 return quiet(fd,deadline);
}
static int admission(int fd, long long deadline) {
 unsigned char data[9]; size_t used = 0;
 for (;;) {
  if (wait_fd(fd,POLLIN,deadline)) return 0;
  ssize_t n = receive(fd,data+used,sizeof(data)-used);
  if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
  if (n < 0) return 0;
  if (!n) return used == sizeof(request) && !memcmp(data,request,sizeof(request));
  used += (size_t)n; if (used > sizeof(request)) return 0;
 }
}
static int serve(int native, int listener) {
 long long next_read = 0;
 while (!stopping) {
  struct pollfd entries[2] = {{listener,POLLIN,0},{native,POLLIN,0}};
  int rc = poll(entries,2,250);
  if (rc < 0 && errno == EINTR) continue;
  if (rc < 0 || entries[1].revents || (entries[0].revents&(POLLERR|POLLHUP|POLLNVAL))) return 71;
  if (!(entries[0].revents&POLLIN)) continue;
  int client = accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
  if (client < 0 && (errno == EINTR || errno == EAGAIN)) continue;
  if (client < 0) return 71;
  long long deadline = milliseconds()+750; uid_t uid; gid_t gid;
  if (getpeereid(client,&uid,&gid) || uid != OBSERVER_ID || gid != OBSERVER_ID || !admission(client,deadline)) {
   if (close(client)) return 71;
   continue;
  }
  unsigned char response[8] = {'A','X','N','S',1,2,0,0};
  long long start = milliseconds();
  if (start >= next_read) {
   next_read = start+1000;
   rc = native_read(native,deadline,&response[5]);
   if (rc) { (void)close(client); return stopping ? 0 : rc; }
  }
  /* Client loss does not authorize reuse of an incomplete native exchange. The
   * exchange above has finished; a write/close failure cannot poison it. */
  (void)send_bytes(client,response,sizeof(response),deadline);
  if (close(client)) return 71;
 }
 return 0;
}
static void initialize(void) {
 extern char **environ; static char *empty[] = {NULL}; environ = empty;
 closefrom(3); need(!setgroups(0,NULL) && identity(0));
 int null = open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC); need(null >= 0);
 for (int fd=0; fd<3; fd++) need(dup2(null,fd) == fd);
 if (null > 2) need(!close(null));
 struct rlimit files = {16,16}, core = {0,0}, data = {8*1024*1024,8*1024*1024};
 need(!setrlimit(RLIMIT_NOFILE,&files) && !setrlimit(RLIMIT_CORE,&core) && !setrlimit(RLIMIT_DATA,&data));
 struct sigaction action; sigset_t mask; memset(&action,0,sizeof(action));
 need(!sigemptyset(&action.sa_mask) && !sigemptyset(&mask) && !sigprocmask(SIG_SETMASK,&mask,NULL));
 action.sa_handler = SIG_DFL;
 for (int signal=1; signal<NSIG; signal++) {
  /* OpenBSD reserves SIGTHR for libc thread cancellation; sigaction rejects it. */
  if (signal != SIGKILL && signal != SIGSTOP && signal != SIGTHR) need(!sigaction(signal,&action,NULL));
 }
 action.sa_handler = SIG_IGN; need(!sigaction(SIGPIPE,&action,NULL));
 action.sa_handler = stop; need(!sigaction(SIGTERM,&action,NULL) && !sigaction(SIGINT,&action,NULL));
}
static int run_reader(const char *control_path, const char *listener_directory) {
 long long deadline = milliseconds()+3000;
 initialize();
 image_metadata();
 int native = native_connect(control_path,deadline); need(native == 3);
 int listener = listener_bind(listener_directory);
 if (listener != 4) { need(dup2(listener,4) == 4 && !close(listener)); listener = 4; }
 need(milliseconds() < deadline);
 drop(); need(identity(32764) && !listen(listener,8) && milliseconds() < deadline);
 int rc = serve(native,listener);
 need(!close(native) && !close(listener));
 return stopping ? 0 : rc;
}
int main(int argc, char **argv) {
 (void)argv;
 if (argc != 1 || getuid() || geteuid() || getgid() || getegid() || issetugid() || !profile()) return 1;
 return run_reader(CTLSOCKET,"/var/run/arxwall-ntpd-status");
}
