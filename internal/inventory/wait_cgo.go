// SPDX-License-Identifier: BSD-3-Clause
//go:build cgo && (openbsd || darwin || linux)

package inventory

/*
#include <sys/types.h>
#include <sys/wait.h>
#include <errno.h>
#include <string.h>

// Observe only the owned direct child. Do not reap it: its process-group ID
// must remain reserved until the caller finishes group cleanup.
static int arx_inventory_exited(int pid, int *exited) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) == -1)
        return errno;
    *exited = info.si_pid != 0;
    return 0;
}
*/
import "C"

import "syscall"

const waitAvailable = true

func childExited(pid int) (bool, error) {
	var exited C.int
	if code := C.arx_inventory_exited(C.int(pid), &exited); code != 0 {
		return false, syscall.Errno(code)
	}
	return exited != 0, nil
}
