/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable libc signal-profile assertion, no descriptors or native facts. */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
int main(void) {
	struct sigaction action;
	sigset_t all, previous;
	if (sigfillset(&all) || pthread_sigmask(SIG_SETMASK, &all, &previous)) return 1;
	errno = 0;
	int refused = sigaction(SIGTHR, NULL, &action) == -1 && errno == EINVAL;
	if (pthread_sigmask(SIG_SETMASK, &previous, NULL) || !refused) return 1;
	puts("reserved-thread-signal-refused");
	return 0;
}
