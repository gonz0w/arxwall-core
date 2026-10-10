/* SPDX-License-Identifier: BSD-3-Clause */
/* Literal disposable failure fixtures, never product options. */
#include <sys/types.h>
#include <sys/resource.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
	char bytes[4096];
	struct rlimit limit;
	if (argc != 2 || getrlimit(RLIMIT_NPROC, &limit) || limit.rlim_cur != 32 || limit.rlim_max != 32) return 71;
	if (strcmp(argv[1], "descendant") && strcmp(argv[1], "fork-cap")) close(3);
	if (!strcmp(argv[1], "eof-stall")) { close(1); for (;;) pause(); }
	if (!strcmp(argv[1], "descendant")) {
		pid_t child = fork();
		if (child == -1) return 71;
		if (child) return 0;
		/* Parent exits but this descendant keeps the pipe and group alive. */
		for (;;) pause();
	}
	if (!strcmp(argv[1], "fork-cap")) {
		int count = 0;
		for (;;) {
			pid_t child = fork();
			if (!child) for (;;) pause();
			if (child == -1) {
				if (errno != EAGAIN || !count) return 71;
				break;
			}
			if (++count >= 32) return 71;
		}
		if (write(1, "nproc-cap-hit\n", 14) != 14) return 71;
		for (;;) pause();
	}
	if (!strcmp(argv[1], "flood")) {
		memset(bytes, 'x', sizeof(bytes));
		for (;;) if (write(1, bytes, sizeof(bytes)) <= 0) return 71;
	}
	if (write(1, "{}", 2) != 2) return 71;
	return !strcmp(argv[1], "failed-exit") ? 71 : 0;
}
