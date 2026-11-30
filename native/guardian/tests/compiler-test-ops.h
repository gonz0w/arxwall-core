/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_COMPILER_TEST_OPS_H
#define ARX_COMPILER_TEST_OPS_H
#if !defined(ARX_COMPILER_TEST)
#error "test-only complete effect interception"
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0x10000
#endif
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 0x20000
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x400
#endif
uid_t arxc_getuid(void);uid_t arxc_geteuid(void);
gid_t arxc_getgid(void);gid_t arxc_getegid(void);
int arxc_uname(struct utsname *);
struct passwd *arxc_getpwnam(const char *);struct passwd *arxc_getpwuid(uid_t);
struct group *arxc_getgrnam(const char *);struct group *arxc_getgrgid(gid_t);
int arxc_clock_gettime(clockid_t,struct timespec *);
int arxc_sigaction(int,const struct sigaction *,struct sigaction *);
int arxc_open(const char *,int,...);int arxc_lstat(const char *,struct stat *);int arxc_fstat(int,struct stat *);
int arxc_socketpair(int,int,int,int [2]);int arxc_close(int);pid_t arxc_fork(void);
int arxc_fcntl(int,int,...);int arxc_dup2(int,int);int arxc_closefrom(int);int arxc_chdir(const char *);
mode_t arxc_umask(mode_t);int arxc_setrlimit(int,const struct rlimit *);
int arxc_sigemptyset(sigset_t *);int arxc_sigprocmask(int,const sigset_t *,sigset_t *);
int arxc_setgroups(int,const gid_t *);int arxc_setresgid(gid_t,gid_t,gid_t);int arxc_setresuid(uid_t,uid_t,uid_t);
int arxc_getgroups(int,gid_t *);int arxc_getresgid(gid_t *,gid_t *,gid_t *);int arxc_getresuid(uid_t *,uid_t *,uid_t *);
int arxc_unveil(const char *,const char *);int arxc_pledge(const char *,const char *);
int arxc_execve(const char *,char *const [],char *const []);_Noreturn void arxc_exit(int);
int arxc_poll(struct pollfd *,nfds_t,int);ssize_t arxc_send(int,const void *,size_t,int);
ssize_t arxc_recv(int,void *,size_t,int);int arxc_shutdown(int,int);pid_t arxc_waitpid(pid_t,int *,int);int arxc_kill(pid_t,int);
#define getuid arxc_getuid
#define geteuid arxc_geteuid
#define getgid arxc_getgid
#define getegid arxc_getegid
#define uname arxc_uname
#define getpwnam arxc_getpwnam
#define getpwuid arxc_getpwuid
#define getgrnam arxc_getgrnam
#define getgrgid arxc_getgrgid
#define clock_gettime arxc_clock_gettime
#define sigaction(...) arxc_sigaction(__VA_ARGS__)
#define open arxc_open
#define lstat arxc_lstat
#define fstat arxc_fstat
#define socketpair arxc_socketpair
#define close arxc_close
#define fork arxc_fork
#define fcntl arxc_fcntl
#define dup2 arxc_dup2
#define closefrom arxc_closefrom
#define chdir arxc_chdir
#define umask arxc_umask
#define setrlimit arxc_setrlimit
#undef sigemptyset
#define sigemptyset arxc_sigemptyset
#define sigprocmask arxc_sigprocmask
#define setgroups arxc_setgroups
#define setresgid arxc_setresgid
#define setresuid arxc_setresuid
#define getgroups arxc_getgroups
#define getresgid arxc_getresgid
#define getresuid arxc_getresuid
#define unveil arxc_unveil
#define pledge arxc_pledge
#define execve arxc_execve
#define _exit arxc_exit
#define poll arxc_poll
#define send arxc_send
#define recv arxc_recv
#define shutdown arxc_shutdown
#define waitpid arxc_waitpid
#define kill arxc_kill
#endif
