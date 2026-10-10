/* SPDX-License-Identifier: BSD-3-Clause */
/* Foreground fixed listener. No installation, reset operation or auto-restart. */
#include "startup.h"
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int signal) { (void)signal; stopping = 1; }
static void require(int ok) { if (!ok) _exit(70); }
static long long now(void) {
 struct timespec value;
 require(!clock_gettime(CLOCK_MONOTONIC,&value));
 return (long long)value.tv_sec*1000+value.tv_nsec/1000000;
}

static int finish(pid_t pid, long long deadline) {
 siginfo_t info;
 int status, expired = 0;
 for (;;) {
  memset(&info,0,sizeof(info));
  if (waitid(P_PID,pid,&info,WEXITED|WNOHANG|WNOWAIT)) {
   if (errno == EINTR) continue;
   _exit(70); // Retain synced interlock; lifecycle is unresolved.
  }
  if (info.si_pid == pid) {
   int success = !expired && now() < deadline && info.si_code == CLD_EXITED && !info.si_status;
   pid_t reaped;
   do {reaped = waitpid(pid,&status,WNOHANG);} while (reaped == -1 && errno == EINTR);
   require(reaped == pid);
   return success && WIFEXITED(status) && !WEXITSTATUS(status);
  }
  if (now() >= deadline) {
   if (expired) _exit(70); // No blocking reap of an uninterruptible child.
   require(!kill(pid,SIGKILL) || errno == ESRCH);
   expired = 1;
   deadline = now()+2000;
  }
  if (poll(NULL,0,10) == -1 && errno != EINTR) _exit(70);
 }
}

static void child(int connection) {
 struct sigaction action;
 sigset_t mask;
 char *argv[] = {(char *)arx_rule_listener_program(),NULL};
 char *env[] = {"LANG=C","LC_ALL=C",NULL};
 memset(&action,0,sizeof(action));
 action.sa_handler = SIG_DFL;
 require(!sigemptyset(&action.sa_mask) && !sigemptyset(&mask));
 require(!sigaction(SIGINT,&action,NULL) && !sigaction(SIGTERM,&action,NULL) &&
     !sigaction(SIGPIPE,&action,NULL) && !sigaction(SIGHUP,&action,NULL));
 require(!sigprocmask(SIG_SETMASK,&mask,NULL) && setsid() != -1);
 require(dup2(connection,3) == 3 && !fcntl(3,F_SETFD,0));
 closefrom(4); // State/lock and listener cannot reach the privileged read entry.
 require(getdtablecount() == 4);
 execve(arx_rule_listener_program(),argv,env);
 _exit(70);
}

int main(int argc, char **argv) {
 struct arx_rule_listener state;
 struct rlimit files = {128,128}, core = {0,0}, processes = {32,32};
 struct sockaddr_un address;
 struct sigaction action;
 struct stat before,after;
 sigset_t mask;
 uid_t ru,eu,su;gid_t rg,eg,sg;
 int null, listener, directory;
 (void)argv;
 require(argc == 1 && !getuid() && !geteuid() && !getgid() && !getegid());
 closefrom(3);
 require(!getresuid(&ru,&eu,&su) && !ru && !eu && !su &&
     !getresgid(&rg,&eg,&sg) && !rg && !eg && !sg && !setgroups(0,NULL) && !getgroups(0,NULL));
 require(!setrlimit(RLIMIT_NOFILE,&files) && !setrlimit(RLIMIT_CORE,&core) && !setrlimit(RLIMIT_NPROC,&processes));
 null = open("/dev/null",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
 require(null == 3 && dup2(null,0) == 0 && dup2(null,1) == 1 && dup2(null,2) == 2 && !close(null));
 memset(&action,0,sizeof(action));action.sa_handler = stop;
 require(!sigemptyset(&action.sa_mask) && !sigemptyset(&mask) && !sigprocmask(SIG_SETMASK,&mask,NULL));
 require(!sigaction(SIGINT,&action,NULL) && !sigaction(SIGTERM,&action,NULL));
 action.sa_handler = SIG_DFL;require(!sigaction(SIGCHLD,&action,NULL));
 require(!arx_rule_listener_open(&state));
 // The path walk may return namespace at 3 and journal at 4. Preserve it
 // above both final slots before dup2 can replace either startup handle.
 directory = fcntl(state.directory,F_DUPFD_CLOEXEC,5);
 require(directory >= 5 && !close(state.directory));
 state.directory = directory;
 // Put the journal at 3 before creating the listener at 4; keep namespace held.
 require(dup2(state.journal,3) == 3);
 if (state.journal != 3) require(!close(state.journal));
 require(!fcntl(3,F_SETFD,FD_CLOEXEC));
 listener = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
 require(listener == 4 && !fchdir(state.directory));
 memset(&address,0,sizeof(address));address.sun_family = AF_UNIX;
 require(strlcpy(address.sun_path,"read.sock",sizeof(address.sun_path)) < sizeof(address.sun_path));
 address.sun_len = (socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(address.sun_path)+1);
 (void)umask(077);
 require(!bind(listener,(struct sockaddr *)&address,address.sun_len));
 require(!fstatat(state.directory,"read.sock",&before,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(before.st_mode) &&
     !before.st_uid && before.st_gid == 65534 && before.st_nlink == 1);
 require(!fchownat(state.directory,"read.sock",0,65534,AT_SYMLINK_NOFOLLOW) &&
     !fchmodat(state.directory,"read.sock",0660,0) &&
     !fstatat(state.directory,"read.sock",&after,AT_SYMLINK_NOFOLLOW) &&
     before.st_dev == after.st_dev && before.st_ino == after.st_ino && S_ISSOCK(after.st_mode) &&
     !after.st_uid && after.st_gid == 65534 && (after.st_mode & 07777) == 0660 && after.st_nlink == 1);
 require(!chdir("/") && !close(state.directory) && !listen(listener,8));
 require(getdtablecount() == 5 && !unveil(arx_rule_listener_program(),"x") &&
     !unveil(NULL,NULL) && !pledge("stdio unix proc exec",NULL));
 while (!stopping) {
  struct pollfd event = {listener,POLLIN,0};
  uid_t uid;gid_t gid;
  pid_t pid;
  int connection,ready = poll(&event,1,100);
  long long deadline;
  if (ready == -1) {if (errno == EINTR) continue;_exit(70);}
  if (!ready || stopping) continue;
  require(!(event.revents & (POLLERR|POLLHUP|POLLNVAL)));
  connection = accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
  if (connection == -1) {if (errno == EINTR || errno == EAGAIN) continue;_exit(70);}
  if (getpeereid(connection,&uid,&gid) || uid != 65534 || gid != 65534) {
   require(!close(connection));continue; // Never receive bytes/rights or mark.
  }
  require(!fstat(3,&after) && !after.st_size);
  require(pwrite(3,"!",1,0) == 1 && !fsync(3)); // Before any child can exist.
  if (stopping) _exit(70); // Conservative marked stop, no replacement.
  deadline = now()+12000;
  pid = fork();require(pid != -1);
  if (!pid) child(connection);
  require(!close(connection));
  require(finish(pid,deadline)); // Every failure retains mark and exits.
  require(!ftruncate(3,0) && !fsync(3)); // Only after zero exit and direct reap.
 }
 require(!close(listener) && !close(3));
 _exit(0); // Socket deliberately remains; operator owns removal/reconciliation.
}
