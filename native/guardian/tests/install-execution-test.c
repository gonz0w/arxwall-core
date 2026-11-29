/* SPDX-License-Identifier: BSD-3-Clause */
/* Expectations fixed before the adapter edit, UNCOMPILED/UNRUN:
 * exact8.0/root/amd64; fixed pfctl path/metadata and bounded read-only regular
 * input; original sole-waiter SIGCHLD contract; pending/terminal/stopped/trapped
 * same-PID distinctions; other PID/ECHILD/EINTR never retirement; fixed TERM/KILL
 * success never retirement; checked monotonic conversion and pause EINTR.
 * Every subject OS leaf is intercepted. Fake fork and noreturn longjmp _exit
 * exercise the actual child branch, fixed argv/environment and setup/exec
 * failures without a real process, signal, limit, file, PF or credential action.
 * No native owner/NoChild/cleanup proof is constructed by this fixture.
 * Existing install-test.c/ install-v2-test.c own deadline/backward-clock cases;
 * install-rule-read-test.c continues to cover the same predicate's four reads.
 */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD8 amd64 target required; no host validation profile
#endif
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <net/pfvar.h>
#include <arpa/inet.h>
#include <sha2.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <setjmp.h>
#include "../install-platform.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "execution source expectation line %d\n", __LINE__); exit(1); } } while (0)
static const char *mode = "normal", *release_name = "8.0", *system_name = "OpenBSD", *machine_name = "amd64";
static uid_t real_uid, effective_uid;
static gid_t real_gid, effective_gid;
static unsigned leaves, opens, metadata_reads, forks, waits, signals, clocks, pauses;
static unsigned masks, empty_sets, child_signals, limits, duplicate_calls, closefrom_calls, execs, exits;
static pid_t fork_result = 43, wait_result;
static int wait_status, wait_error, kill_error, last_signal, clock_error, pause_error, child_active;
static struct timespec clock_value;
static jmp_buf child_return;
static const int input_fd = 11, program_fd = 21;
static const pid_t original_child = 43;
static int is(const char *name) { return !strcmp(mode, name); }
static int forbidden(void) { CHECK(0); return -1; }
static uid_t observed_getuid(void) { return real_uid; }
static uid_t observed_geteuid(void) { return effective_uid; }
static gid_t observed_getgid(void) { return real_gid; }
static gid_t observed_getegid(void) { return effective_gid; }
static int observed_uname(struct utsname *host)
{
	memset(host, 0, sizeof(*host));
	strlcpy(host->sysname, system_name, sizeof(host->sysname));
	strlcpy(host->release, release_name, sizeof(host->release));
	strlcpy(host->machine, machine_name, sizeof(host->machine));
	return is("uname-error") ? -1 : 0;
}
static void metadata(struct stat *out, int kind)
{
	memset(out, 0, sizeof(*out)); out->st_dev = 1; out->st_ino = kind + 1;
	out->st_nlink = 1; out->st_mode = kind < 2 ? S_IFDIR | 0755 : S_IFREG | 0555;
	out->st_size = kind == 2 ? 1024 : 0;
	out->st_gid = kind == 2 ? 7 : 0;
	out->st_mtim.tv_sec = out->st_ctim.tv_sec = 50;
	if (kind == 0 && is("root-mode")) out->st_mode = S_IFDIR | 0775;
	if (kind == 1 && is("sbin-device")) out->st_dev = 2;
	if (kind == 1 && is("sbin-owner")) out->st_uid = 1;
	if (kind == 2 && is("program-kind")) out->st_mode = S_IFLNK | 0555;
	if (kind == 2 && is("program-mode")) out->st_mode = S_IFREG | 0755;
	if (kind == 2 && is("program-owner")) out->st_uid = 1;
	if (kind == 2 && is("program-group")) out->st_gid = 1;
	if (kind == 2 && is("program-wheel")) out->st_gid = 0;
	if (kind == 2 && is("program-links")) out->st_nlink = 2;
	if (kind == 2 && is("program-empty")) out->st_size = 0;
}
static int observed_lstat(const char *path, struct stat *out)
{
	leaves++; metadata_reads++;
	int kind = !strcmp(path, "/") ? 0 : !strcmp(path, "/sbin") ? 1 : !strcmp(path, "/sbin/pfctl") ? 2 : -1;
	CHECK(kind >= 0);
	if (is("lstat-error")) { errno = EIO; return -1; }
	metadata(out, kind); return 0;
}
static int observed_fstat(int fd, struct stat *out)
{
	leaves++; metadata_reads++; CHECK(fd == input_fd || fd == program_fd);
	if (is("fstat-error")) { errno = EIO; return -1; }
	metadata(out, 2);
	if (fd == program_fd) {
		if (is("program-drift") || (is("child-program-drift") && child_active)) out->st_ino++;
	} else {
		out->st_mode = S_IFREG | 0400; out->st_size = 1024;
		if (is("input-kind")) out->st_mode = S_IFIFO | 0400;
		if (is("input-empty")) out->st_size = 0;
		if (is("input-large")) out->st_size = 1024 * 1024 + 1;
		if (is("input-max")) out->st_size = 1024 * 1024;
	}
	return 0;
}
static int observed_open(const char *path, int flags, ...)
{
	leaves++; opens++;
	if (!strcmp(path, "/sbin/pfctl")) {
		CHECK(flags == (O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
		if (is("program-open-error")) { errno = EIO; return -1; }
		return program_fd;
	}
	CHECK(child_active && !strcmp(path, "/dev/null") && flags == (O_RDWR | O_NOFOLLOW | O_CLOEXEC));
	return is("child-null-error") ? -1 : is("child-null-low") ? 2 : 31;
}
static int observed_fcntl(int fd, int command, ...)
{
	leaves++; CHECK(fd == input_fd && command == F_GETFL);
	if (is("input-flags-error")) { errno = EIO; return -1; }
	return is("input-write") ? O_RDWR : O_RDONLY;
}
static off_t observed_lseek(int fd, off_t offset, int whence)
{ leaves++; CHECK(fd == input_fd && offset == 0 && whence == SEEK_SET); return is("input-seek-error") ? -1 : 0; }
static int observed_sigaction(int signal_number, const struct sigaction *action, struct sigaction *old)
{
	leaves++;
	if (!action) {
		CHECK(signal_number == SIGCHLD && old && !child_active); memset(old, 0, sizeof(*old));
		old->sa_handler = is("parent-ignore") ? SIG_IGN : SIG_DFL;
		if (is("parent-nocldwait")) old->sa_flags = SA_NOCLDWAIT;
		return is("parent-sigaction-error") ? -1 : 0;
	}
	CHECK(child_active && !old && action->sa_handler == SIG_DFL && action->sa_flags == 0);
	CHECK(signal_number == (child_signals == 0 ? SIGINT : child_signals == 1 ? SIGTERM : SIGCHLD)); child_signals++;
	return (is("child-sigint") && signal_number == SIGINT) || (is("child-sigterm") && signal_number == SIGTERM) ||
	    (is("child-sigchld") && signal_number == SIGCHLD) ? -1 : 0;
}
static pid_t observed_fork(void)
{ leaves++; forks++; if (!fork_result) child_active = 1; return fork_result; }
static int observed_sigemptyset(sigset_t *set)
{
	leaves++; CHECK(child_active && set); empty_sets++; memset(set, 0, sizeof(*set));
	return is("child-empty-set") ? -1 : 0;
}
static int observed_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{ leaves++; CHECK(child_active && how == SIG_SETMASK && set && !old); masks++; return is("child-mask") ? -1 : 0; }
static int observed_setrlimit(int resource, const struct rlimit *limit)
{
	leaves++; CHECK(child_active && limit); limits++;
	if (resource == RLIMIT_NOFILE) CHECK(limit->rlim_cur == 128 && limit->rlim_max == 128);
	else CHECK(resource == RLIMIT_CORE && limit->rlim_cur == 0 && limit->rlim_max == 0);
	return (is("child-files-limit") && resource == RLIMIT_NOFILE) || (is("child-core-limit") && resource == RLIMIT_CORE) ? -1 : 0;
}
static mode_t observed_umask(mode_t mask)
{ leaves++; CHECK(child_active && mask == 077); return 022; }
static int observed_dup2(int source, int target)
{
	leaves++; CHECK(child_active); duplicate_calls++;
	CHECK(source == (target == STDIN_FILENO ? input_fd : 31));
	CHECK(target == (int)duplicate_calls - 1);
	return is("child-dup-error") ? -1 : target;
}
static void observed_closefrom(int low)
{ leaves++; CHECK(child_active && low == 3 && duplicate_calls == 3); closefrom_calls++; }
static int observed_execve(const char *path, char *const argv[], char *const env[])
{
	static const char *arguments[] = {"/sbin/pfctl", "-N", "-q", "-o", "none", "-f", "-"};
	leaves++; execs++; CHECK(child_active && closefrom_calls == 1 && !strcmp(path, "/sbin/pfctl"));
	for (unsigned i = 0; i < sizeof(arguments)/sizeof(arguments[0]); i++) CHECK(argv[i] && !strcmp(argv[i], arguments[i]));
	CHECK(!argv[7] && !strcmp(env[0], "LANG=C") && !strcmp(env[1], "LC_ALL=C") && !env[2]);
	errno = ENOEXEC; return -1;
}
static _Noreturn void observed_exit(int status)
{ CHECK(child_active && status == 78); exits++; longjmp(child_return, 1); }
static pid_t observed_waitpid(pid_t child, int *status, int options)
{
	leaves++; waits++; CHECK(child == original_child && status && options == WNOHANG);
	if (wait_result < 0) errno = wait_error;
	*status = wait_status; return wait_result;
}
static int observed_kill(pid_t child, int signal_number)
{
	leaves++; signals++; CHECK(child == original_child && (signal_number == SIGTERM || signal_number == SIGKILL));
	last_signal = signal_number;
	if (kill_error) { errno = kill_error; return -1; } return 0;
}
static int observed_clock_gettime(clockid_t clock_id, struct timespec *out)
{ leaves++; clocks++; CHECK(clock_id == CLOCK_MONOTONIC && out); *out = clock_value; return clock_error ? -1 : 0; }
static int observed_nanosleep(const struct timespec *delay, struct timespec *remaining)
{
	leaves++; pauses++; CHECK(delay && !delay->tv_sec && delay->tv_nsec == 10000000 && !remaining);
	if (pause_error) { errno = pause_error; return -1; } return 0;
}
static int observed_openat(int fd, const char *path, int flags, ...)
{ (void)fd; (void)path; (void)flags; return forbidden(); }
static int observed_ioctl(int fd, unsigned long operation, ...)
{ (void)fd; (void)operation; return forbidden(); }
static int observed_sysctl(const int *name, u_int count, void *old, size_t *size, const void *input, size_t amount)
{ (void)name; (void)count; (void)old; (void)size; (void)input; (void)amount; return forbidden(); }
static int observed_getentropy(void *out, size_t size)
{ (void)out; (void)size; return forbidden(); }

#define getuid observed_getuid
#define geteuid observed_geteuid
#define getgid observed_getgid
#define getegid observed_getegid
#define uname observed_uname
#define open observed_open
#define lstat observed_lstat
#define fstat observed_fstat
#define fcntl observed_fcntl
#define lseek observed_lseek
#define sigaction(...) observed_sigaction(__VA_ARGS__)
#define fork observed_fork
#define sigemptyset observed_sigemptyset
#define sigprocmask observed_sigprocmask
#define setrlimit observed_setrlimit
#define umask observed_umask
#define dup2 observed_dup2
#define closefrom observed_closefrom
#define execve observed_execve
#define _exit observed_exit
#define waitpid observed_waitpid
#define kill observed_kill
#define clock_gettime observed_clock_gettime
#define nanosleep observed_nanosleep
/* Uncalled subject leaves must trap if this fixture's scope changes. */
#define openat observed_openat
#define ioctl observed_ioctl
#define sysctl observed_sysctl
#define getentropy observed_getentropy
#include "../install-platform.c"

int arx_guardian_installed_admission(void) { return -1; }
int arx_guardian_boot_admission(void) { return -1; }
int arx_guardian_run_observation_flags(struct arx_guardian_install_owner *owner, const char *name, uint32_t *out)
{ (void)owner; (void)name; (void)out; return -1; }
static void reset(void)
{
	mode = "normal"; release_name = "8.0"; system_name = "OpenBSD"; machine_name = "amd64";
	real_uid = effective_uid = real_gid = effective_gid = 0;
	leaves = opens = metadata_reads = forks = waits = signals = clocks = pauses = 0;
	masks = empty_sets = child_signals = limits = duplicate_calls = closefrom_calls = execs = exits = 0;
	fork_result = original_child; wait_result = 0; wait_status = wait_error = kill_error = last_signal = clock_error = pause_error = child_active = 0;
	clock_value.tv_sec = 12; clock_value.tv_nsec = 345678999;
}
static void expect_guard_refusal(void)
{
	int status = 91; uint64_t milliseconds = 92;
	CHECK(arx_guardian_install_program() == -1 && arx_guardian_install_program_same(program_fd) == -1);
	CHECK(arx_guardian_install_birth(input_fd, program_fd) == -1);
	CHECK(arx_guardian_install_wait(original_child, &status) == -1 && status == 91);
	CHECK(arx_guardian_install_signal(original_child, 1) == -1);
	CHECK(arx_guardian_install_clock(&milliseconds) == -1 && milliseconds == 92);
	CHECK(arx_guardian_install_pause() == -1 && !leaves);
}
static void guard_cases(void)
{
	for (unsigned i = 0; i < 4; i++) {
		reset(); if (i == 0) real_uid = 1; if (i == 1) effective_uid = 1; if (i == 2) real_gid = 1; if (i == 3) effective_gid = 1;
		expect_guard_refusal();
	}
	const char *releases[] = {"7.9", "8.1", "8.0-current", "8.00", ""};
	for (unsigned i = 0; i < sizeof(releases)/sizeof(releases[0]); i++) { reset(); release_name = releases[i]; expect_guard_refusal(); }
	reset(); system_name = "OtherBSD"; expect_guard_refusal();
	reset(); machine_name = "arm64"; expect_guard_refusal();
	reset(); mode = "uname-error"; expect_guard_refusal();
	/* Final closure now selects8.0 throughout this adapter; no native owner or
	 * admission follows. Release/root negatives above continue to refuse. */
	reset(); CHECK(supported() && context_supported() && !leaves);
}
static void program_and_birth_cases(void)
{
	reset(); CHECK(arx_guardian_install_program() == program_fd && opens == 1);
	CHECK(!arx_guardian_install_program_same(program_fd));
	CHECK(arx_guardian_install_birth(input_fd, program_fd) == original_child && forks == 1 && !child_active);
	const char *failures[] = {"program-open-error", "root-mode", "sbin-device", "sbin-owner", "program-kind", "program-mode", "program-owner", "program-group", "program-wheel", "program-links", "program-empty", "program-drift", "lstat-error", "fstat-error"};
	for (unsigned i = 0; i < sizeof(failures)/sizeof(failures[0]); i++) {
		reset(); mode = failures[i];
		if (is("program-open-error")) CHECK(arx_guardian_install_program() == -1);
		else CHECK(arx_guardian_install_program_same(program_fd) == -1);
		CHECK(!forks);
	}
	const char *bad_input[] = {"input-flags-error", "input-write", "input-kind", "input-empty", "input-large", "input-seek-error", "parent-ignore", "parent-nocldwait", "parent-sigaction-error"};
	for (unsigned i = 0; i < sizeof(bad_input)/sizeof(bad_input[0]); i++) {
		reset(); mode = bad_input[i]; CHECK(arx_guardian_install_birth(input_fd, program_fd) == -1 && !forks);
	}
	reset(); mode = "input-max"; CHECK(arx_guardian_install_birth(input_fd, program_fd) == original_child && forks == 1);
	reset(); CHECK(arx_guardian_install_program_same(2) == -1 && !leaves);
	CHECK(arx_guardian_install_birth(2, program_fd) == -1 && !leaves && !forks);
	reset(); fork_result = -1; CHECK(arx_guardian_install_birth(input_fd, program_fd) == -1 && forks == 1 && !child_active);
}
static void child_setup_cases(void)
{
	const char *failures[] = {"child-empty-set", "child-mask", "child-sigint", "child-sigterm", "child-sigchld", "child-files-limit", "child-core-limit", "child-program-drift", "child-null-error", "child-null-low", "child-dup-error", "normal"};
	for (unsigned i = 0; i < sizeof(failures)/sizeof(failures[0]); i++) {
		reset(); mode = failures[i]; fork_result = 0;
		if (setjmp(child_return) == 0) { (void)arx_guardian_install_birth(input_fd, program_fd); CHECK(0); }
		CHECK(forks == 1 && child_active && exits == 1);
		if (is("normal")) CHECK(empty_sets == 2 && masks == 1 && child_signals == 3 && limits == 2 && duplicate_calls == 3 && closefrom_calls == 1 && execs == 1);
		else CHECK(!execs);
	}
}
static void wait_and_signal_cases(void)
{
	int status;
	reset(); status = 91; CHECK(arx_guardian_install_wait(original_child, &status) == 0 && status == 91 && waits == 1);
	const int terminal[] = {0, 7 << 8, SIGTERM, SIGSEGV | 0200};
	for (unsigned i = 0; i < sizeof(terminal)/sizeof(terminal[0]); i++) {
		reset(); wait_result = original_child; wait_status = terminal[i]; status = 91;
		CHECK(arx_guardian_install_wait(original_child, &status) == 1 && status == (i == 0 ? 0 : 1) && waits == 1);
	}
	const int stops[] = {(SIGSTOP << 8) | 0177, (SIGTRAP << 8) | 0177, 0177777};
	for (unsigned i = 0; i < sizeof(stops)/sizeof(stops[0]); i++) {
		reset(); wait_result = original_child; wait_status = stops[i]; status = 91;
		CHECK(arx_guardian_install_wait(original_child, &status) == -1 && status == 91 && waits == 1);
	}
	reset(); wait_result = original_child + 1; status = 91;
	CHECK(arx_guardian_install_wait(original_child, &status) == -1 && status == 91);
	const int errors[] = {ECHILD, EINTR};
	for (unsigned i = 0; i < sizeof(errors)/sizeof(errors[0]); i++) {
		reset(); wait_result = -1; wait_error = errors[i]; status = 91;
		CHECK(arx_guardian_install_wait(original_child, &status) == -1 && status == 91 && errno == errors[i]);
	}
	reset(); status = 91;
	CHECK(arx_guardian_install_wait(0, &status) == -1 && arx_guardian_install_wait(-1, &status) == -1 && arx_guardian_install_wait(original_child, NULL) == -1 && !waits && status == 91);
	for (int action = 1; action <= 2; action++) {
		reset(); status = 91; CHECK(!arx_guardian_install_signal(original_child, action) && signals == 1);
		CHECK(last_signal == (action == 1 ? SIGTERM : SIGKILL));
		/* kill success, including a kernel zombie no-op, does not retire a child. */
		CHECK(arx_guardian_install_wait(original_child, &status) == 0 && status == 91);
	}
	reset(); kill_error = ESRCH; CHECK(arx_guardian_install_signal(original_child, 1) == -1 && signals == 1);
	reset(); CHECK(arx_guardian_install_signal(0, 1) == -1 && arx_guardian_install_signal(-1, 2) == -1 && arx_guardian_install_signal(original_child, 0) == -1 && arx_guardian_install_signal(original_child, 3) == -1 && !signals);
}
static void clock_and_pause_cases(void)
{
	uint64_t milliseconds = 91, maximum_seconds = (UINT64_MAX - 999) / 1000;
	reset(); CHECK(!arx_guardian_install_clock(&milliseconds) && milliseconds == 12345 && clocks == 1);
	reset(); clock_value.tv_sec = (time_t)maximum_seconds; clock_value.tv_nsec = 999999999;
	CHECK(!arx_guardian_install_clock(&milliseconds) && milliseconds == maximum_seconds * 1000 + 999);
	for (unsigned i = 0; i < 5; i++) {
		reset(); milliseconds = 91;
		if (i == 0) clock_error = 1;
		if (i == 1) clock_value.tv_sec = -1;
		if (i == 2) clock_value.tv_nsec = -1;
		if (i == 3) clock_value.tv_nsec = 1000000000;
		if (i == 4) clock_value.tv_sec = (time_t)(maximum_seconds + 1);
		CHECK(arx_guardian_install_clock(&milliseconds) == -1 && milliseconds == 91 && clocks == 1);
	}
	reset(); CHECK(arx_guardian_install_clock(NULL) == -1 && !clocks);
	CHECK(!arx_guardian_install_pause() && pauses == 1);
	pause_error = EINTR; CHECK(arx_guardian_install_pause() == -1 && pauses == 2 && errno == EINTR);
}
int main(void)
{
	guard_cases(); program_and_birth_cases(); child_setup_cases(); wait_and_signal_cases(); clock_and_pause_cases(); return 0;
}
