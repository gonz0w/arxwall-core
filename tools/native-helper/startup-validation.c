/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable root fixture mutations only; no production service entry. */
#include "../../native/pfrule/startup.h"
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define BASE "/home/arxwall-startup"
#define JAIL BASE "/jail"
#define WORKER JAIL "/worker"
#define LOCK BASE "/owner/owner.lock"
static void require_at(int ok, int line) {
	if (!ok) { dprintf(1, "startup-check-%d\n", line); _exit(71); }
}
#define require(ok) require_at((ok), __LINE__)
static void watchdog(int sig) { (void)sig; _exit(70); }
static void refused(void) {
	struct arx_rule_startup state;
	int count = getdtablecount();
	require(arx_rule_startup_open(&state) == -1);
	require(state.jail == -1 && state.owner == -1 && getdtablecount() == count);
}
static void accepted(void) {
	struct arx_rule_startup state;
	int count = getdtablecount();
	require(!arx_rule_startup_open(&state));
	require(fcntl(state.jail, F_GETFD) == FD_CLOEXEC && fcntl(state.owner, F_GETFD) == FD_CLOEXEC);
	require(!arx_rule_startup_close(&state) && getdtablecount() == count);
}
static void wait_ok(pid_t pid) {
	int status;
	require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
}
static void mutate_header(off_t offset, const void *value, size_t size) {
	int fd;
	require(!chmod(WORKER, 0755));
	fd = open(WORKER, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	require(fd >= 0 && pwrite(fd, value, size, offset) == (ssize_t)size && !close(fd));
	require(!chmod(WORKER, 0555));
}

static void check_profiles(void) {
	require(arx_rule_profile("OpenBSD", "7.9", "amd64"));
	require(arx_rule_profile("OpenBSD", "8.0", "amd64"));
	require(!arx_rule_profile("OpenBSD", "8.0", "arm64"));
	require(!arx_rule_profile("other", "8.0", "amd64"));
	const char *invalid[] = {"", "7.8", "7.9-stable", "8.00", "8.0-current", "8.1"};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
		require(!arx_rule_profile("OpenBSD", invalid[i], "amd64"));
}
int main(void) {
	check_profiles();
	struct arx_rule_startup state;
	struct rlimit files = {128, 128}, core = {0, 0}, processes = {32, 32};
	Elf64_Ehdr eh = {0};
	Elf64_Phdr ph = {0};
	int fd, output[2];
	pid_t child;
	char frame[512 * 1024 + 1];
	size_t size = 0;
	closefrom(3);
	require(!getuid() && !setrlimit(RLIMIT_NOFILE, &files) && !setrlimit(RLIMIT_CORE, &core) && !setrlimit(RLIMIT_NPROC, &processes));
	require(signal(SIGALRM, watchdog) != SIG_ERR);
	alarm(30);
	accepted();
	/* Independently opened lock in another process cannot acquire ownership;
	 * closing the child's inherited reference must not unlock the parent. */
	require(!arx_rule_startup_open(&state));
	child = fork(); require(child >= 0);
	if (!child) { require(!arx_rule_startup_close(&state)); refused(); _exit(0); }
	wait_ok(child);
	refused();
	require(!arx_rule_startup_close(&state));
	accepted();

	require(!chmod(BASE, 0775)); refused(); require(!chmod(BASE, 0755));
	require(!chown(BASE, 32765, 0)); refused(); require(!chown(BASE, 0, 0));
	require(!chmod(JAIL, 01755)); refused(); require(!chmod(JAIL, 0755));
	require(!chmod(JAIL, 0700)); refused(); require(!chmod(JAIL, 0755));
	require(!chown(JAIL, 0, 32765)); refused(); require(!chown(JAIL, 0, 0));
	require(!rename(JAIL, BASE "/moved") && !symlink("moved", JAIL)); refused();
	require(!unlink(JAIL) && !rename(BASE "/moved", JAIL));
	require(!rename(BASE, BASE "-moved") && !symlink("arxwall-startup-moved", BASE)); refused();
	require(!unlink(BASE) && !rename(BASE "-moved", BASE));

	require(!chmod(WORKER, 0755)); refused(); require(!chmod(WORKER, 0555));
	require(!chmod(WORKER, 04555)); refused(); require(!chmod(WORKER, 0555));
	require(!chown(WORKER, 32765, 0)); refused(); require(!chown(WORKER, 0, 0));
	require(!link(WORKER, BASE "/hardlink")); refused(); require(!unlink(BASE "/hardlink"));
	require(!rename(WORKER, BASE "/saved") && !symlink("../saved", WORKER)); refused();
	require(!unlink(WORKER));
	require(!mkfifo(WORKER, 0555)); refused(); require(!unlink(WORKER));
	require(!mkdir(WORKER, 0555)); refused(); require(!rmdir(WORKER));
	refused(); /* Missing executable. */
	require(!rename(BASE "/saved", WORKER));
	fd = open(JAIL "/extra", O_WRONLY | O_CREAT | O_EXCL, 0444);
	require(fd >= 0 && !close(fd)); refused(); require(!unlink(JAIL "/extra"));

	fd = open(WORKER, O_RDONLY | O_CLOEXEC);
	require(fd >= 0 && pread(fd, &eh, sizeof(eh), 0) == (ssize_t)sizeof(eh) &&
	    pread(fd, &ph, sizeof(ph), (off_t)eh.e_phoff) == (ssize_t)sizeof(ph) && !close(fd));
	Elf64_Phdr bad = ph;
	bad.p_type = PT_INTERP; mutate_header((off_t)eh.e_phoff, &bad, sizeof(bad)); refused();
	bad.p_type = PT_DYNAMIC; mutate_header((off_t)eh.e_phoff, &bad, sizeof(bad)); refused();
	mutate_header((off_t)eh.e_phoff, &ph, sizeof(ph));
	Elf64_Ehdr broken = eh;
	broken.e_phoff = UINT64_MAX; mutate_header(0, &broken, sizeof(broken)); refused();
	broken = eh; broken.e_machine = EM_386; mutate_header(0, &broken, sizeof(broken)); refused();
	broken = eh; broken.e_entry = 0; mutate_header(0, &broken, sizeof(broken)); refused();
	mutate_header(0, &eh, sizeof(eh));
	accepted();

	require(!chmod(BASE "/owner", 0755)); refused(); require(!chmod(BASE "/owner", 0700));
	require(!chmod(LOCK, 0644)); refused(); require(!chmod(LOCK, 0600));
	require(!chown(LOCK, 32765, 0)); refused(); require(!chown(LOCK, 0, 0));
	require(!link(LOCK, BASE "/lock-link")); refused(); require(!unlink(BASE "/lock-link"));
	require(!rename(LOCK, BASE "/saved-lock") && !symlink("../saved-lock", LOCK)); refused();
	require(!unlink(LOCK)); refused();
	require(!mkfifo(LOCK, 0600)); refused(); require(!unlink(LOCK));
	require(!rename(BASE "/saved-lock", LOCK));
	fd = open(LOCK, O_WRONLY); require(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
	refused(); fd = open(LOCK, O_WRONLY | O_TRUNC); require(fd >= 0 && !close(fd));
	accepted();
	child = fork(); require(child >= 0);
	if (!child) { require(!setgroups(0, NULL) && !setresgid(32765,32765,32765) && !setresuid(32765,32765,32765)); refused(); _exit(0); }
	wait_ok(child);

	/* Validate, rename the original jail, put an empty replacement at its old
	 * name, and execute from the held directory. This tests descriptor selection,
	 * not safety against an administrator modifying a running jail. */
	require(open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW) == 3);
	require(!arx_rule_startup_open(&state) && !pipe2(output, O_CLOEXEC));
	require(!rename(JAIL, BASE "/moved") && !mkdir(JAIL, 0755));
	child = fork(); require(child >= 0);
	if (!child) {
		char *argv[] = {"/worker", NULL}, *env[] = {"LANG=C", "LC_ALL=C", NULL};
		int null;
		require(setsid() == getpid());
		null = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
		require(null >= 0 && dup2(null, 0) == 0 && dup2(null, 2) == 2 && !close(null));
		require(!arx_rule_startup_enter(&state) && dup2(output[1], 1) == 1);
		closefrom(4); /* Includes inherited owner lock, never LOCK_UN. */
		require(!setgroups(0, NULL) && !setresgid(32765,32765,32765) && !setresuid(32765,32765,32765));
		require(getdtablecount() == 4 && !fcntl(3, F_SETFD, 0));
		require(!unveil("/worker", "x") && !unveil(NULL, NULL) && !pledge("stdio proc exec", NULL));
		execve("/worker", argv, env); _exit(71);
	}
	require(!close(output[1]) && !close(3) && !fcntl(output[0], F_SETFL, O_NONBLOCK));
	/* Test fixture watchdog; production three-second/group lifecycle remains
	 * the separately qualified supervisor component, not this root controller. */
	for (;;) {
		struct pollfd event = {output[0], POLLIN | POLLHUP, 0};
		require(poll(&event, 1, 5000) > 0);
		ssize_t n = read(output[0], frame + size, sizeof(frame) - size);
		if (n == -1 && (errno == EINTR || errno == EAGAIN)) continue;
		require(n >= 0);
		if (!n) break;
		size += (size_t)n; require(size < sizeof(frame));
	}
	wait_ok(child);
	require(!close(output[0]) && !arx_rule_startup_close(&state));
	require(!rmdir(JAIL) && !rename(BASE "/moved", JAIL));
	accepted();
	alarm(0);
	require(write(1, frame, size) == (ssize_t)size);
	puts("\n{\"unsafe_paths_refused\":true,\"static_shape_refused\":true,\"exclusive_owner\":true,\"no_descriptor_leak\":true,\"held_jail_selected\":true}");
	return 0;
}
