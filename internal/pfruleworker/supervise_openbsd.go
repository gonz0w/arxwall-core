//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package pfruleworker

/*
#cgo CFLAGS: -Wall -Wextra -Werror
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ARX_FRAME_MAX (512 * 1024)
enum { ARX_READY = 1, ARX_TIMEOUT, ARX_LIMIT, ARX_EXIT };
struct arx_session { size_t size; char data[ARX_FRAME_MAX + 1]; };

static int arx_owner_take(void) {
	struct stat st;
	int flags = fcntl(4, F_GETFL);
	if (flags == -1 || (flags & O_ACCMODE) != O_RDONLY || fstat(4, &st) ||
	    !S_ISREG(st.st_mode) || st.st_uid || st.st_gid ||
	    (st.st_mode & 07777) != 0600 || st.st_nlink != 1 || st.st_size) return EINVAL;
	return fcntl(4, F_SETFD, FD_CLOEXEC) ? errno : 0;
}
static int arx_owner_close(void) { return close(4) ? errno : 0; }
static long long arx_now(void) {
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now)) _exit(70);
	return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
static void arx_signal(pid_t pid) {
	if (kill(pid, SIGKILL) == -1 && errno != ESRCH) _exit(70);
}

static int arx_session_run(struct arx_session *result) {
	int output[2], eof = 0, outcome = ARX_READY, status = 0;
	pid_t child, waited;
	siginfo_t info;
	sigset_t blocked, previous;
	long long deadline = arx_now() + 3000;
	result->size = 0;
	if (pipe2(output, O_CLOEXEC | O_NONBLOCK)) return ARX_EXIT;
	// Prevent inherited Go signal handlers from running in the fork-only image.
	if (sigfillset(&blocked) || pthread_sigmask(SIG_SETMASK, &blocked, &previous)) _exit(70);
	child = fork();
	if (child && pthread_sigmask(SIG_SETMASK, &previous, NULL)) _exit(70);
	if (child == -1) {
		int first = close(output[0]), second = close(output[1]);
		if (first || second) _exit(70);
		return ARX_EXIT;
	}
	if (!child) {
		char *argv[] = {"/worker", NULL};
		char *env[] = {"LANG=C", "LC_ALL=C", NULL};
		struct sigaction action, original;
		memset(&action, 0, sizeof(action));
		if (sigemptyset(&action.sa_mask)) _exit(71);
		action.sa_handler = SIG_DFL;
		for (int sig = 1; sig < NSIG; sig++) {
			// SIGTHR belongs to libc thread cancellation; its wrapper rejects
			// application sigaction, even a query. It is not a Go handler.
			if (sig == SIGKILL || sig == SIGSTOP || sig == SIGTHR) continue;
			if (sigaction(sig, NULL, &original)) _exit(71);
			if (original.sa_handler != SIG_DFL && original.sa_handler != SIG_IGN && sigaction(sig, &action, NULL)) _exit(71);
		}
		// No Go, allocation, locks, stdio or callbacks in the post-fork child.
		if (setsid() != getpid() || dup2(output[1], 1) != 1 || fcntl(1, F_SETFL, 0)) _exit(71);
		closefrom(4); // Owner lock and every runtime/pipe descriptor stay in parent.
		if (getdtablecount() != 4 || fcntl(3, F_SETFD, 0)) _exit(71);
		if (sigprocmask(SIG_SETMASK, &previous, NULL)) _exit(71);
		execve("/worker", argv, env);
		_exit(71);
	}
	if (close(output[1])) _exit(70);
	while (!eof && outcome == ARX_READY) {
		struct pollfd event = {output[0], POLLIN | POLLHUP, 0};
		long long left = deadline - arx_now();
		ssize_t n;
		if (left <= 0) { outcome = ARX_TIMEOUT; break; }
		if (poll(&event, 1, (int)left) == -1) {
			if (errno == EINTR) continue;
			outcome = ARX_EXIT; break;
		}
		n = read(output[0], result->data + result->size, sizeof(result->data) - result->size);
		if (n == -1 && (errno == EINTR || errno == EAGAIN)) continue;
		if (n < 0) { outcome = ARX_EXIT; break; }
		if (!n) { eof = 1; break; }
		result->size += (size_t)n;
		if (result->size > ARX_FRAME_MAX) outcome = ARX_LIMIT;
	}
	// Keep the direct child waitable while signalling its owned group. WNOWAIT
	// prevents PID reuse before the last SIGKILL, including after normal exit.
	memset(&info, 0, sizeof(info));
	while (outcome == ARX_READY) {
		if (waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT)) {
			if (errno == EINTR) continue;
			_exit(70);
		}
		if (info.si_pid == child) {
			if (info.si_code != CLD_EXITED || info.si_status) outcome = ARX_EXIT;
			break;
		}
		if (arx_now() >= deadline) { outcome = ARX_TIMEOUT; break; }
		(void)poll(NULL, 0, 1);
	}
	// Always resolve the group before facts, even a descendant that closed
	// output after its parent exited. Also cover a child stalled before setsid.
	arx_signal(-child);
	arx_signal(child);
	deadline = arx_now() + 2000;
	for (;;) {
		waited = waitpid(child, &status, WNOHANG);
		if (waited == child) break;
		if (waited == -1 && errno != EINTR) _exit(70);
		if (arx_now() >= deadline) _exit(70);
		(void)poll(NULL, 0, 1);
	}
	for (;;) {
		if (kill(-child, 0) == -1) { if (errno != ESRCH) _exit(70); break; }
		if (arx_now() >= deadline) _exit(70);
		(void)poll(NULL, 0, 1);
	}
	if (close(output[0])) _exit(70);
	if (outcome == ARX_READY && (!eof || !WIFEXITED(status) || WEXITSTATUS(status))) outcome = ARX_EXIT;
	if (outcome != ARX_READY) result->size = 0;
	return outcome;
}
*/
import "C"

import (
	"errors"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/gonz0w/arxwall-core/internal/platform/openbsd"
)

func nativeSupervise() ([]byte, error) {
	// Backstop the entire native call/closure, never abandon an executing C call.
	// Actual uninterruptible kernel hangs and scheduler failure remain unqualified.
	watchdog := time.AfterFunc(6*time.Second, func() { os.Exit(70) })
	defer watchdog.Stop()
	return supervise(&nativeSupervision{})
}

type nativeSupervision struct {
	reader *openbsd.PFReader
	owner  bool
}

func (n *nativeSupervision) prepare() error {
	if code := C.arx_owner_take(); code != 0 {
		return syscall.Errno(code)
	}
	n.owner = true
	reader, err := openbsd.TakeInheritedPFBeforePledge()
	if err != nil {
		return err
	}
	n.reader = reader
	if err := openbsd.Unveil("/worker", "x"); err != nil {
		return err
	}
	if err := openbsd.LockUnveil(); err != nil {
		return err
	}
	return openbsd.Pledge("stdio proc exec", nil)
}

func (n *nativeSupervision) worker() ([]byte, error) {
	result := (*C.struct_arx_session)(C.malloc(C.size_t(C.sizeof_struct_arx_session)))
	defer C.free(unsafe.Pointer(result))
	switch C.arx_session_run(result) {
	case C.ARX_READY:
		if result.size == 0 || result.size > MaxFrameBytes {
			return nil, ErrFrame
		}
		return C.GoBytes(unsafe.Pointer(&result.data[0]), C.int(result.size)), nil
	case C.ARX_TIMEOUT:
		return nil, ErrWorkerTimeout
	case C.ARX_LIMIT:
		return nil, ErrWorkerLimit
	default:
		return nil, ErrWorkerExit
	}
}

func (n *nativeSupervision) close() error {
	var errs []error
	if n.reader != nil {
		errs = append(errs, n.reader.Close())
		n.reader = nil
	}
	if n.owner {
		if code := C.arx_owner_close(); code != 0 {
			errs = append(errs, syscall.Errno(code))
		}
		n.owner = false
	}
	return errors.Join(errs...)
}

func (n *nativeSupervision) seal() error { return openbsd.Pledge("stdio", nil) }
