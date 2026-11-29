/* SPDX-License-Identifier: BSD-3-Clause */
#include "platform.h"
#include "admission.h"
#include <string.h>
#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
int arx_guardian_plan_realtime(struct arx_guardian_realtime *out)
{
 struct utsname host;struct timespec now;
 if(out)memset(out,0,sizeof(*out));
 if(!out||arx_guardian_installed_admission()||getuid()||geteuid()||getgid()||getegid()||
  uname(&host)||strcmp(host.sysname,"OpenBSD")||strcmp(host.release,"8.0")||strcmp(host.machine,"amd64")||
  clock_gettime(CLOCK_REALTIME,&now)||now.tv_sec<0||now.tv_nsec<0||now.tv_nsec>=1000000000L||
  (uint64_t)now.tv_sec>ARX_GUARDIAN_PLAN_UTC_MAX)return -1;
 out->seconds=(uint64_t)now.tv_sec;out->nanoseconds=(uint32_t)now.tv_nsec;return 0;
}
#else
int arx_guardian_plan_realtime(struct arx_guardian_realtime *out)
{if(out)memset(out,0,sizeof(*out));return -1;}
#endif
