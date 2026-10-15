/* SPDX-License-Identifier: BSD-3-Clause */
/* Independent, read-only disposable kernel-profile oracle. No Core headers. */
#include <sys/types.h>
#include <sys/sysctl.h>
#include <signal.h>
#include <sys/proc.h>
#define PLEDGENAMES
#include <sys/pledge.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	struct kinfo_proc p;
	size_t size = sizeof(p);
	const char *error = NULL;
	pid_t pid;
	uint64_t known = 0;
	int first = 1;
	if (argc != 2 || getuid() != 0 || geteuid() != 0) return 1;
	if (!strcmp(argv[1], "census")) {
  struct kinfo_proc entries[32];size_t bytes=sizeof(entries);
  int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_UID,32764,sizeof(entries[0]),32};
  if(sysctl(mib,6,entries,&bytes,NULL,0)||bytes>=sizeof(entries)||bytes%sizeof(entries[0]))return 1;
  size_t count=bytes/sizeof(entries[0]);
  for(size_t i=0;i<count;i++)if(entries[i].p_uid!=32764)return 1;
  printf("{\"version\":1,\"count\":%zu,\"only_pid\":%d}\n",count,count==1?entries[0].p_pid:0);return 0;
 }
 if (!strcmp(argv[1], "self")) pid = getpid();
	else {
		pid = strtonum(argv[1], 1, INT32_MAX, &error);
		if (error) return 1;
		char canonical[32];
		if (snprintf(canonical, sizeof(canonical), "%d", pid) <= 0 ||
		    strcmp(canonical, argv[1])) return 1;
	}
	int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid, sizeof(p), 1};
	memset(&p, 0, sizeof(p));
	if (pledge("stdio ps", NULL) || sysctl(mib, 6, &p, &size, NULL, 0) ||
	    size != sizeof(p) || p.p_pid != pid || p.p_ngroups < 0 ||
	    p.p_ngroups > KI_NGROUPS) return 1;
	if (printf("{\"version\":1,\"kind\":\"independent-ntpd-kernel-profile\","
	    "\"ids\":[%u,%u,%u,%u,%u,%u],\"group_count\":%d,"
	    "\"pledged\":%s,\"promises\":[", p.p_ruid, p.p_uid, p.p_svuid,
	    p.p_rgid, p.p_gid, p.p_svgid, p.p_ngroups,
	    p.p_psflags & PS_PLEDGE ? "true" : "false") < 0) return 1;
	for (size_t i = 0; pledgenames[i].bits; i++) {
		known |= pledgenames[i].bits;
		if (p.p_pledge & pledgenames[i].bits) {
			if (printf("%s\"%s\"", first ? "" : ",", pledgenames[i].name) < 0) return 1;
			first = 0;
		}
	}
	if (printf("],\"unknown_promises\":%s,\"unveil_active\":%s,"
	    "\"unveil_locked\":%s,\"live\":%s}\n",
	    (p.p_pledge & PLEDGE_USERSET & ~known) ? "true" : "false",
	    p.p_eflag & EPROC_UNVEIL ? "true" : "false",
	    p.p_eflag & EPROC_LKUNVEIL ? "true" : "false",
	    !(p.p_psflags & (PS_ZOMBIE | PS_EMBRYO | PS_EXITING | PS_TRACED)) &&
	    p.p_stat != SSTOP && p.p_stat != SDEAD ? "true" : "false") < 0) return 1;
	return fflush(stdout) || ferror(stdout) ? 1 : 0;
}
