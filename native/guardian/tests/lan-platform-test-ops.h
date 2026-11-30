/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_LAN_PLATFORM_TEST_OPS_H
#define ARX_LAN_PLATFORM_TEST_OPS_H
#if !defined(ARX_LAN_PLATFORM_TEST)
#error "test-only complete effect interception"
#endif
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <ifaddrs.h>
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
uid_t arxl_getuid(void);uid_t arxl_geteuid(void);
gid_t arxl_getgid(void);gid_t arxl_getegid(void);
int arxl_uname(struct utsname *);
struct passwd *arxl_getpwnam(const char *);struct passwd *arxl_getpwuid(uid_t);
struct group *arxl_getgrnam(const char *);struct group *arxl_getgrgid(gid_t);
int arxl_clock_gettime(clockid_t,struct timespec *);
int arxl_sigaction(int,const struct sigaction *,struct sigaction *);
int arxl_open(const char *,int,...);int arxl_lstat(const char *,struct stat *);int arxl_fstat(int,struct stat *);
int arxl_socketpair(int,int,int,int [2]);int arxl_close(int);pid_t arxl_fork(void);
int arxl_fcntl(int,int,...);int arxl_dup2(int,int);int arxl_closefrom(int);int arxl_chdir(const char *);
mode_t arxl_umask(mode_t);int arxl_setrlimit(int,const struct rlimit *);
int arxl_sigemptyset(sigset_t *);int arxl_sigprocmask(int,const sigset_t *,sigset_t *);
int arxl_setgroups(int,const gid_t *);int arxl_setresgid(gid_t,gid_t,gid_t);int arxl_setresuid(uid_t,uid_t,uid_t);
int arxl_getgroups(int,gid_t *);int arxl_getresgid(gid_t *,gid_t *,gid_t *);int arxl_getresuid(uid_t *,uid_t *,uid_t *);
int arxl_unveil(const char *,const char *);int arxl_pledge(const char *,const char *);
int arxl_execve(const char *,char *const [],char *const []);_Noreturn void arxl_exit(int);
int arxl_poll(struct pollfd *,nfds_t,int);ssize_t arxl_send(int,const void *,size_t,int);
ssize_t arxl_recv(int,void *,size_t,int);int arxl_shutdown(int,int);pid_t arxl_waitpid(pid_t,int *,int);int arxl_kill(pid_t,int);

#ifndef TCPS_ESTABLISHED
#define TCPS_ESTABLISHED 4
#endif
/* Selected field fixture, NOT a target ABI-layout claim. */
enum { PF_IN=1, PF_OUT=2, PF_PASS=0, PF_ADDR_ADDRMASK=0, PF_ADDR_NONE=7, PF_OP_NONE=0, PF_OP_EQ=2, PF_STATE_NORMAL=1, PF_SK_WIRE=0, PF_SK_STACK=1 };
#define PFRULE_IFBOUND 0x00010000
#define PFSTATE_SLOPPY 2
#define DIOCGETRULE 1
#define DIOCGETRULES 2
#define DIOCXEND 3
#define DIOCGETSTATES 4
struct pf_addr { unsigned char addr8[16]; };
struct pf_addr_wrap { struct { struct { struct pf_addr addr,mask; } a; } v; unsigned char type; };
struct pf_rule_addr { struct pf_addr_wrap addr; uint16_t port[2]; unsigned char neg,port_op; };
struct pf_rule {
 struct pf_rule_addr src,dst;char label[64],ifname[16],rcv_ifname[16];
 struct { struct pf_addr_wrap addr; } nat,rdr,route;
 uint32_t nr,rule_flag;int onrdomain,rtableid;
 sa_family_t af;unsigned char action,direction,quick,ifnot,proto,keep_state,rt,naf,flags,flagset;
};
struct pfioc_rule { uint32_t ticket,nr;char anchor[1024],anchor_call[1024];struct pf_rule rule; };
struct pfsync_state_key { struct pf_addr addr[2];uint16_t port[2],rdomain;sa_family_t af; };
struct pfsync_state { char ifname[16];struct pfsync_state_key key[2];struct { unsigned char state; } src,dst;uint32_t rule,anchor,nat_rule;int32_t rtableid[2];sa_family_t af;unsigned char proto,direction,rt;uint16_t state_flags; };
struct pfioc_states { size_t ps_len;struct pfsync_state *ps_states; };
int arxl_ioctl(int,unsigned long,...);
int arxl_getifaddrs(struct ifaddrs **);void arxl_freeifaddrs(struct ifaddrs *);
unsigned arxl_if_nametoindex(const char *);
int arxl_getpeername(int,struct sockaddr *,socklen_t *);int arxl_getsockname(int,struct sockaddr *,socklen_t *);
int arxl_getsockopt(int,int,int,void *,socklen_t *);
int arxl_socket(int,int,int);int arxl_setsockopt(int,int,int,const void *,socklen_t);
int arxl_bind(int,const struct sockaddr *,socklen_t);int arxl_listen(int,int);int arxl_accept4(int,struct sockaddr *,socklen_t *,int);
#define ioctl arxl_ioctl
#define getifaddrs arxl_getifaddrs
#define freeifaddrs arxl_freeifaddrs
#define if_nametoindex arxl_if_nametoindex
#define getpeername arxl_getpeername
#define getsockname arxl_getsockname
#define getsockopt arxl_getsockopt
#define socket arxl_socket
#define setsockopt arxl_setsockopt
#define bind arxl_bind
#define listen arxl_listen
#define accept4 arxl_accept4

#define getuid arxl_getuid
#define geteuid arxl_geteuid
#define getgid arxl_getgid
#define getegid arxl_getegid
#define uname arxl_uname
#define getpwnam arxl_getpwnam
#define getpwuid arxl_getpwuid
#define getgrnam arxl_getgrnam
#define getgrgid arxl_getgrgid
#define clock_gettime arxl_clock_gettime
#define sigaction(...) arxl_sigaction(__VA_ARGS__)
#define open arxl_open
#define lstat arxl_lstat
#define fstat arxl_fstat
#define socketpair arxl_socketpair
#define close arxl_close
#define fork arxl_fork
#define fcntl arxl_fcntl
#define dup2 arxl_dup2
#define closefrom arxl_closefrom
#define chdir arxl_chdir
#define umask arxl_umask
#define setrlimit arxl_setrlimit
#undef sigemptyset
#define sigemptyset arxl_sigemptyset
#define sigprocmask arxl_sigprocmask
#define setgroups arxl_setgroups
#define setresgid arxl_setresgid
#define setresuid arxl_setresuid
#define getgroups arxl_getgroups
#define getresgid arxl_getresgid
#define getresuid arxl_getresuid
#define unveil arxl_unveil
#define pledge arxl_pledge
#define execve arxl_execve
#define _exit arxl_exit
#define poll arxl_poll
#define send arxl_send
#define recv arxl_recv
#define shutdown arxl_shutdown
#define waitpid arxl_waitpid
#define kill arxl_kill
#endif
