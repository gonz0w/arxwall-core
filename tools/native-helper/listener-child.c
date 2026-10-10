/* SPDX-License-Identifier: BSD-3-Clause */
/* Static disposable failure/completion image. Selection is compile-time only. */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#ifndef FIXTURE_MODE
#error fixture mode required
#endif
extern char **environ;
static void require(int ok) { if (!ok) _exit(77); }
int main(int argc, char **argv) {
 struct rlimit limit;
 int null,type;
 socklen_t length = sizeof(type);
 uid_t uid;gid_t gid;
 (void)argv;
 require(argc == 1 && !getuid() && !geteuid() && !getgid() && !getegid() && !getgroups(0,NULL));
 require(getdtablecount() == 4 && !fcntl(3,F_GETFD) &&
     !getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&length) && type == SOCK_STREAM &&
     !getpeereid(3,&uid,&gid) && uid == 65534 && gid == 65534);
 require(!getrlimit(RLIMIT_NOFILE,&limit) && limit.rlim_cur == 128 && limit.rlim_max == 128);
 require(!getrlimit(RLIMIT_CORE,&limit) && !limit.rlim_cur && !limit.rlim_max);
 require(!getrlimit(RLIMIT_NPROC,&limit) && limit.rlim_cur == 32 && limit.rlim_max == 32);
 require(environ[0] && environ[1] && !environ[2] && !strcmp(environ[0],"LANG=C") && !strcmp(environ[1],"LC_ALL=C"));
 // These fail if the inherited parent pledge/unveil survive fresh exec.
 null = open("/dev/null",O_RDONLY);require(null >= 4 && !close(null));
#if FIXTURE_MODE == 1
 for (;;) pause();
#elif FIXTURE_MODE == 2
 _exit(1);
#elif FIXTURE_MODE == 3
 const char request[] = "{\"version\":1,\"operation\":\"pf-rules\"}";
 const char frame[] = "{\"version\":1,\"rules\":{\"scope\":\"main-labelled-only\",\"scanned\":0,\"counters\":[]}}";
 char data[sizeof(request)];size_t used = 0;ssize_t count;
 // Parent deliberately handed a nonblocking connection; simulate fixed admission.
 int flags = fcntl(3,F_GETFL);require(flags != -1 && !fcntl(3,F_SETFL,flags & ~O_NONBLOCK));
 while ((count = read(3,data+used,sizeof(data)-used)) > 0) {used += (size_t)count;require(used < sizeof(data));}
 require(!count && used == sizeof(request)-1 && !memcmp(data,request,used));
 sleep(1);
 require(write(3,frame,sizeof(frame)-1) == (ssize_t)sizeof(frame)-1);
 _exit(0);
#else
#error invalid fixture mode
#endif
}
