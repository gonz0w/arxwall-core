/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed disposable Go-worker supervisor; not a product broker or service. */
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

#define MAX_OUTPUT (512 * 1024)
enum outcome { READY = 1, TIMEOUT, LIMIT, EXIT_FAILED };
static char frame[MAX_OUTPUT + 1], accepted[MAX_OUTPUT + 1];
static size_t size;
static void require_at(int ok, int line) {
	if (!ok) { dprintf(1, "supervisor-check-%d\n", line); _exit(71); }
}
#define require(ok) require_at((ok), __LINE__)
static void watchdog(int sig) { (void)sig; _exit(70); }
static long long milliseconds(void) {
	struct timespec now;
	require(!clock_gettime(CLOCK_MONOTONIC, &now));
	return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
static void kill_group(pid_t child) {
	if (kill(-child, SIGKILL) == -1) require(errno == ESRCH);
}
static void wait_group_gone(pid_t child) {
	long long deadline = milliseconds() + 2000;
	for (;;) {
		if (kill(-child, 0) == -1) { require(errno == ESRCH); return; }
		require(milliseconds() < deadline);
		(void)poll(NULL, 0, 1);
	}
}

static int session(const char *mode) {
	int output[2], status = 0, rejected = 0, eof = 0, reaped = 0;
	pid_t child;
	long long deadline = milliseconds() + 3000;
	size = 0;
	require(!pipe2(output, O_CLOEXEC | O_NONBLOCK));
	child = fork();
	require(child >= 0);
	if (!child) {
		char *worker[] = {"/worker", NULL};
		char *fixture[] = {"/fixture", (char *)mode, NULL};
		char *env[] = {"LANG=C", "LC_ALL=C", NULL};
		int actual = !strcmp(mode, "normal") || !strncmp(mode, "bad-", 4);
		require(setsid() == getpid());
		require(dup2(output[1], 1) == 1 && !fcntl(1, F_SETFL, 0));
		if (!strcmp(mode, "bad-device")) require(dup2(4, 3) == 3);
		if (!strcmp(mode, "bad-type")) require(dup2(1, 3) == 3);
		if (!strcmp(mode, "bad-missing")) require(!close(3));
		closefrom(4);
		if (strcmp(mode, "bad-missing")) require(!fcntl(3, F_SETFD, 0));
		require(getdtablecount() == (!strcmp(mode, "bad-missing") ? 3 : 4));
		execve(actual ? "/worker" : "/fixture", actual ? worker : fixture, env);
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
		count = read(output[0], frame + size, sizeof(frame) - size);
		if (count == -1 && (errno == EINTR || errno == EAGAIN)) continue;
		if (count < 0) { rejected = EXIT_FAILED; break; }
		if (!count) { eof = 1; break; }
		size += (size_t)count;
		if (size > MAX_OUTPUT) rejected = LIMIT;
	}
	for (;;) {
		pid_t result = waitpid(child, &status, WNOHANG);
		if (result == child) { reaped = 1; break; }
		if (result == -1) { if (errno == EINTR) continue; _exit(71); }
		if (rejected || milliseconds() >= deadline) {
			if (!rejected) rejected = TIMEOUT;
			break;
		}
		(void)poll(NULL, 0, 1);
	}
	/* Kill the group even if the direct child already exited. A descendant may
	 * retain stdout/PF; EOF and successful direct-child exit are independent. */
	if (rejected || !WIFEXITED(status) || WEXITSTATUS(status)) kill_group(child);
	if (!reaped) {
		alarm(2);
		pid_t result;
		do { result = waitpid(child, &status, 0); } while (result == -1 && errno == EINTR);
		alarm(0);
		require(result == child);
	}
	wait_group_gone(child);
	require(!close(output[0]));
	if (rejected) return rejected;
	return eof && WIFEXITED(status) && !WEXITSTATUS(status) ? READY : EXIT_FAILED;
}

int main(void) {
	struct rlimit files = {128, 128}, core = {0, 0}, processes = {32, 32};
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	int null;
	size_t accepted_size;
	closefrom(3);
	require(getuid() == 0 && !setrlimit(RLIMIT_NOFILE, &files) && !setrlimit(RLIMIT_CORE, &core) && !setrlimit(RLIMIT_NPROC, &processes));
	require(open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW) == 3);
	require(open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW) == 4);
	null = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	require(null >= 5 && dup2(null, 0) == 0 && dup2(null, 2) == 2 && !close(null));
	require(!chroot("/home/arxwall-go-worker/jail") && !chdir("/"));
	require(!setgroups(0, NULL) && !setresgid(32765, 32765, 32765) && !setresuid(32765, 32765, 32765));
	require(!getresuid(&ru, &eu, &su) && ru == 32765 && eu == ru && su == ru);
	require(!getresgid(&rg, &eg, &sg) && rg == 32765 && eg == rg && sg == rg);
	require(!unveil("/worker", "x") && !unveil("/fixture", "x") && !unveil(NULL, NULL));
	require(signal(SIGALRM, watchdog) != SIG_ERR);
	require(!pledge("stdio proc exec", NULL));
	require(session("normal") == READY && size > 0);
	accepted_size = size;
	memcpy(accepted, frame, size);
	require(session("bad-device") == EXIT_FAILED && !size);
	require(session("bad-type") == EXIT_FAILED && !size);
	require(session("bad-missing") == EXIT_FAILED && !size);
	require(session("eof-stall") == TIMEOUT && !size);
	require(session("descendant") == TIMEOUT && !size);
	require(session("fork-cap") == TIMEOUT && size == 14 && !memcmp(frame, "nproc-cap-hit\n", 14));
	require(session("flood") == LIMIT);
	require(session("failed-exit") == EXIT_FAILED && size == 2);
	/* Deliberately emit a successful malformed fixture separately; the Go
	 * controller must refuse it with the strict canonical decoder. */
	require(session("partial") == READY && size == 2);
	require(session("normal") == READY && size > 0);
	require(!close(3) && !close(4));
	require(!pledge("stdio", NULL));
	require(write(1, accepted, accepted_size) == (ssize_t)accepted_size);
	require(write(1, "\n{}\n", 4) == 4);
	return 0;
}
