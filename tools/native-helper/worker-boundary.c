/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed disposable supervisor/exec experiment, not a production broker. */
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define MAX_OUTPUT (128 * 1024)
enum outcome { READY = 1, TIMEOUT, LIMIT, EXIT_FAILED, FRAME_FAILED };
static void require(int ok) { if (!ok) _exit(71); }
static void watchdog(int sig) { (void)sig; _exit(70); }
static long long milliseconds(void) {
	struct timespec now;
	require(!clock_gettime(CLOCK_MONOTONIC, &now));
	return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Return only a complete frame from a normally exited worker. Negative cases
 * have no consumable facts. All executions and modes below are literal fixtures. */
static int session(const char *mode) {
	int output[2], status = 0, rejected = 0, eof = 0;
	size_t total = 0;
	char frame[MAX_OUTPUT + 1];
	pid_t child;
	long long deadline = milliseconds() + 1000;
	require(!pipe2(output, O_CLOEXEC | O_NONBLOCK));
	child = fork();
	require(child >= 0);
	if (!child) {
		char *argv[] = {"/worker", (char *)mode, NULL};
		char *env[] = {"LANG=C", "LC_ALL=C", NULL};
		require(dup2(output[1], 1) == 1 && !fcntl(1, F_SETFL, 0));
		/* No stdin request, listener, inherited diagnostics or unrelated FD. */
		closefrom(4);
		require(!fcntl(3, F_SETFD, 0));
		execve("/worker", argv, env);
		_exit(71);
	}
	require(!close(output[1]));
	while (!eof && !rejected) {
		struct pollfd event = {output[0], POLLIN | POLLHUP, 0};
		long long left = deadline - milliseconds();
		ssize_t count;
		if (left <= 0) { rejected = TIMEOUT; break; }
		if (poll(&event, 1, (int)left) == -1) {
			if (errno == EINTR) continue;
			rejected = EXIT_FAILED; break;
		}
		count = read(output[0], frame + total, sizeof(frame) - total);
		if (count == -1 && (errno == EINTR || errno == EAGAIN)) continue;
		if (count < 0) { rejected = EXIT_FAILED; break; }
		if (!count) { eof = 1; break; }
		total += (size_t)count;
		if (total > MAX_OUTPUT) rejected = LIMIT;
	}
	/* EOF can arrive before exit. Apply the same absolute deadline to reaping. */
	for (;;) {
		pid_t reaped = waitpid(child, &status, WNOHANG);
		if (reaped == child) break;
		if (reaped == -1) { if (errno == EINTR) continue; _exit(71); }
		if (rejected || milliseconds() >= deadline) {
			if (!rejected) rejected = TIMEOUT;
			require(!kill(child, SIGKILL));
			alarm(2);
			do { reaped = waitpid(child, &status, 0); } while (reaped == -1 && errno == EINTR);
			alarm(0);
			require(reaped == child);
			break;
		}
		(void)poll(NULL, 0, 1);
	}
	require(!close(output[0]));
	if (rejected) return rejected;
	if (!WIFEXITED(status) || WEXITSTATUS(status)) return EXIT_FAILED;
	return eof && total == 19 && !memcmp(frame, "worker-boundary-ok\n", 19) ? READY : FRAME_FAILED;
}

int main(void) {
	struct rlimit files = {128, 128}, core = {0, 0};
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	int pf, null;
	char *forbidden[] = {"/bin/sh", NULL};
	char *empty[] = {NULL};
	closefrom(3);
	require(getuid() == 0 && !setrlimit(RLIMIT_NOFILE, &files) && !setrlimit(RLIMIT_CORE, &core));
	pf = open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	require(pf == 3);
	null = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	require(null >= 4 && dup2(null, 0) == 0 && dup2(null, 2) == 2 && !close(null));
	require(!chroot("/home/arxwall-helper/worker-jail") && !chdir("/"));
	require(!setgroups(0, NULL) && !setresgid(32765, 32765, 32765) && !setresuid(32765, 32765, 32765));
	require(!getresuid(&ru, &eu, &su) && ru == 32765 && eu == ru && su == ru);
	require(!getresgid(&rg, &eg, &sg) && rg == 32765 && eg == rg && sg == rg);
	require(!unveil("/worker", "x") && !unveil(NULL, NULL));
	require(execve("/bin/sh", forbidden, empty) == -1 && errno == ENOENT);
	require(!signal(SIGALRM, watchdog));
	/* NULL execpromises intentionally allows the fixed new image to collect
	 * before pledge. fork alone retains the supervisor's pledge restrictions. */
	require(!pledge("stdio proc exec", NULL));
	require(session("normal") == READY);
	require(session("stall") == TIMEOUT);
	require(session("flood") == LIMIT);
	require(session("failed-exit") == EXIT_FAILED);
	require(session("partial") == FRAME_FAILED);
	require(session("normal") == READY);
	require(!close(3));
	require(!pledge("stdio", NULL));
	puts("{\"fixed_exec_transition\":true,\"jail_and_ids_persist\":true,\"clean_environment_and_fds\":true,\"readonly_prepledge_ticket\":true,\"timeout_killed_and_reaped\":true,\"bounded_complete_output_only\":true}");
	return 0;
}
