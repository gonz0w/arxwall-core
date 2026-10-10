/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static long long now(void) {
 struct timespec value;
 if (clock_gettime(CLOCK_MONOTONIC, &value)) _exit(70);
 return (long long)value.tv_sec * 1000 + value.tv_nsec / 1000000;
}
int arx_rule_admit(void) {
 const char expected[] = "{\"version\":1,\"operation\":\"pf-rules\"}";
 struct stat st;
 struct utsname os;
 struct sockaddr_un address;
 socklen_t length = sizeof(address), option = sizeof(int);
 uid_t uid;
 gid_t gid;
 int type = 0, listening = 0, flags;
 char request[129];
 size_t used = 0;
 long long deadline = now() + 3000;
 // Check authority before receiving bytes/rights or opening any PF capability.
 if (uname(&os) || strcmp(os.sysname,"OpenBSD") || strcmp(os.release,"7.9") || strcmp(os.machine,"amd64") ||
     fstat(3,&st) || !S_ISSOCK(st.st_mode) ||
     getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&option) || type != SOCK_STREAM || option != sizeof(int)) return 71;
 option = sizeof(int);
 if (getsockopt(3,SOL_SOCKET,SO_ACCEPTCONN,&listening,&option) || listening || option != sizeof(int) ||
     getpeername(3,(struct sockaddr *)&address,&length) || address.sun_family != AF_UNIX ||
     getpeereid(3,&uid,&gid) || uid != 65534 || gid != 65534) return 71;
 flags = fcntl(3,F_GETFL);
 if (flags == -1 || fcntl(3,F_SETFD,FD_CLOEXEC)) return 71;
 for (;;) {
  struct pollfd event = {3,POLLIN|POLLHUP,0};
  union { struct cmsghdr alignment; char bytes[CMSG_SPACE(128*sizeof(int))]; } control;
  struct iovec io = {request+used,sizeof(request)-used};
  struct msghdr message;
  long long left = deadline-now();
  ssize_t size;
  if (left <= 0) return 72;
  if (poll(&event,1,(int)left) == -1) { if (errno == EINTR) continue; return 71; }
  memset(&message,0,sizeof(message));
  message.msg_iov = &io; message.msg_iovlen = 1;
  message.msg_control = control.bytes; message.msg_controllen = sizeof(control.bytes);
  size = recvmsg(3,&message,MSG_DONTWAIT);
  if (size == -1) { if (errno == EINTR || errno == EAGAIN) continue; return 71; }
  // Immediate process exit closes every installed right; never inspect/use it.
  if (message.msg_controllen || (message.msg_flags & (MSG_TRUNC|MSG_CTRUNC))) return 71;
  if (!size) break;
  used += (size_t)size;
  if (used > sizeof(expected)-1 || memcmp(request,expected,used)) return 71;
 }
 if (used != sizeof(expected)-1 || fcntl(3,F_SETFL,flags & ~O_NONBLOCK)) return 71;
 // EOF can arrive at the poll boundary; completion must still be in budget.
 if (now() >= deadline) return 72;
 return 0;
}
