/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable, single-threaded status reader. Never linked into the helper. */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t alarms;

static void
tick(int sig)
{
	(void)sig;
	alarms++;
}

int
main(void)
{
	struct sigaction sa = { .sa_handler = tick };
	struct itimerval timer = { {0, 10000}, {0, 10000} }, off = {0};
	struct pf_status status = {0};
	char line[128];
	int len, fd, interrupted = 0, during, ends[2];

	fd = open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd == -1 || ioctl(fd, DIOCGETSTATUS, &status) || !status.running)
		return 1;
	if (sigemptyset(&sa.sa_mask) || sigaction(SIGALRM, &sa, NULL) ||
	    setitimer(ITIMER_REAL, &timer, NULL))
		return 2;
	for (int i = 0; i < 1024; i++) {
		if (ioctl(fd, DIOCGETSTATUS, &status) == -1) {
			if (errno != EINTR || alarms == 0)
				return 3;
			interrupted++;
		} else if (!status.running)
			return 4;
	}
	if (setitimer(ITIMER_REAL, &off, NULL) ||
	    ioctl(fd, DIOCGETSTATUS, &status) || !status.running)
		return 5;
	during = alarms;
	/* A separate interruptible syscall checks the same handler and trace.
	 * Keep both pipe ends open and send no bytes. */
	if (pipe(ends) || setitimer(ITIMER_REAL, &timer, NULL))
		return 6;
	if (read(ends[0], line, 1) != -1 || errno != EINTR || alarms <= during)
		return 7;
	if (setitimer(ITIMER_REAL, &off, NULL) || close(ends[0]) ||
	    close(ends[1]) || close(fd))
		return 8;
	len = snprintf(line, sizeof(line), "%ld %d %lu %d %d %d\n", (long)getpid(), fd,
	    (unsigned long)DIOCGETSTATUS, during, interrupted, ends[0]);
	return len <= 0 || (size_t)len >= sizeof(line) ||
	    write(STDOUT_FILENO, line, (size_t)len) != len;
}
