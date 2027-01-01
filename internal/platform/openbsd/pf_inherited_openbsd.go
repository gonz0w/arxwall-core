//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

/*
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int arx_pf_take(void) {
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	struct stat st;
	struct rlimit limit;
	struct utsname host;
	struct pf_status status;
	int flags, error = EINVAL;
#ifndef __amd64__
	goto fail;
#endif
	if (uname(&host) || strcmp(host.sysname, "OpenBSD") || strcmp(host.machine, "amd64") ||
	    (strcmp(host.release, "7.9") && strcmp(host.release, "8.0"))) goto fail;
	if (getrlimit(RLIMIT_NOFILE, &limit) || limit.rlim_cur != 128 || limit.rlim_max != 128) goto fail;
	if (getrlimit(RLIMIT_CORE, &limit) || limit.rlim_cur || limit.rlim_max) goto fail;
	if (getrlimit(RLIMIT_NPROC, &limit) || limit.rlim_cur != 32 || limit.rlim_max != 32) goto fail;
	if (getresuid(&ru, &eu, &su) || getresgid(&rg, &eg, &sg)) goto fail;
	if (!ru || ru != eu || ru != su || !rg || rg != eg || rg != sg || getgroups(0, NULL)) { error = EPERM; goto fail; }
	flags = fcntl(3, F_GETFL);
	if (flags == -1 || (flags & O_ACCMODE) != O_RDONLY || fstat(3, &st) || !S_ISCHR(st.st_mode)) goto fail;
	if (fcntl(3, F_SETFD, FD_CLOEXEC)) goto fail;
	memset(&status, 0, sizeof(status));
	if (ioctl(3, DIOCGETSTATUS, &status)) { error = errno; goto fail; }
	return 0;
fail:
	// This process owns its fixed handoff, even on validation failure.
	(void)close(3);
	return error;
}
*/
import "C"

func takeInheritedPF() (*PFReader, error) {
	if err := nativeError(C.arx_pf_take()); err != nil {
		return nil, err
	}
	return &PFReader{fd: 3, opened: true}, nil
}
