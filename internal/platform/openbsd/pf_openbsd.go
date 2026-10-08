//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

/*
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <string.h>
#include <unistd.h>

static int arx_pf_open(int *fd) {
	int value = open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (value == -1) return errno;
	*fd = value;
	return 0;
}
static int arx_pf_status(int fd, unsigned int *running, unsigned long long *states) {
	struct pf_status status;
	memset(&status, 0, sizeof(status));
	if (ioctl(fd, DIOCGETSTATUS, &status) == -1) return errno;
	*running = status.running;
	*states = status.states;
	return 0;
}
static int arx_pf_close(int fd) {
	return close(fd) == -1 ? errno : 0;
}
static int arx_drop(unsigned int uid, unsigned int gid) {
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	if (geteuid() != 0) return EPERM;
	if (setgroups(0, NULL) == -1) return errno;
	if (setresgid(gid, gid, gid) == -1) return errno;
	if (setresuid(uid, uid, uid) == -1) return errno;
	if (getresuid(&ru, &eu, &su) == -1) return errno;
	if (getresgid(&rg, &eg, &sg) == -1) return errno;
	if (ru != uid || eu != uid || su != uid || rg != gid || eg != gid || sg != gid || getgroups(0, NULL) != 0) return EPERM;
	return 0;
}
*/
import "C"

func openPF() (*PFReader, error) {
	var fd C.int
	if err := nativeError(C.arx_pf_open(&fd)); err != nil {
		return nil, err
	}
	return &PFReader{fd: int(fd), opened: true}, nil
}

func readPFStatus(fd int) (PFStatus, error) {
	if fd < 0 || fd > 1<<31-1 {
		return PFStatus{}, ErrInvalidInput
	}
	var running C.uint
	var states C.ulonglong
	if err := nativeError(C.arx_pf_status(C.int(fd), &running, &states)); err != nil {
		return PFStatus{}, err
	}
	return PFStatus{Enabled: running != 0, StateCount: uint64(states)}, nil
}

func closePF(fd int) error {
	if fd < 0 {
		return nil
	}
	return nativeError(C.arx_pf_close(C.int(fd)))
}

func dropPrivileges(uid, gid uint32) error { return nativeError(C.arx_drop(C.uint(uid), C.uint(gid))) }
