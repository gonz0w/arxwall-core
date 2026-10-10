/* SPDX-License-Identifier: BSD-3-Clause
 * Research-only process snapshot experiment; never a product service helper.
 */
#include <sys/types.h>
#include <signal.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/wait.h>
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DIR "/home/arxwall-services"
#define CAP 16384
static struct kinfo_proc records[CAP];
static pid_t owned[4];
static pid_t owner;

static void cleanup(void)
{
	if (getpid() != owner) return;
	for (int i = 0; i < 4; i++) {
		if (owned[i] <= 0) continue;
		kill(owned[i], SIGKILL);
		while (waitpid(owned[i], NULL, 0) == -1 && errno == EINTR) {}
	}
}

static void check(int ok, int line)
{
	if (!ok) {
		fprintf(stderr, "service-probe assertion line %d errno %d\n", line, errno);
		exit(1);
	}
}
#define require(ok) check((ok), __LINE__)

static void drop(void)
{
	require(!setgroups(0, NULL) && !setresgid(32767, 32767, 32767) &&
	    !setresuid(32767, 32767, 32767));
}

static int scan(void)
{
	int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0,
	    sizeof(struct kinfo_proc), CAP};
	size_t size = sizeof(records);
	unsigned count = 0, stopped = 0, zombies = 0;
	require(getuid() == 32767 && geteuid() == 32767);
	require(!unveil(DIR "/probe", "") && !unveil(NULL, NULL));
	require(!pledge("stdio ps", NULL));
	require(!sysctl(mib, 6, records, &size, NULL, 0));
	require(size && size % sizeof(records[0]) == 0 && size < sizeof(records));
	for (size_t i = 0; i < size / sizeof(records[0]); i++) {
		struct kinfo_proc *p = &records[i];
		if (strcmp(p->p_comm, "arxsvcprobe")) continue;
		count++;
		stopped += p->p_stat == SSTOP;
		zombies += p->p_stat == SDEAD;
	}
	require(count == 4 && stopped == 1 && zombies == 1);
	/* A deliberately undersized read must not be interpreted as complete. */
	size = sizeof(records[0]);
	mib[5] = 1;
	require(sysctl(mib, 6, records, &size, NULL, 0) == -1 && errno == ENOMEM);
	puts("{\"cross_uid_snapshot\":true,\"stopped_and_zombie_distinguished\":true,\"short_read_rejected\":true,\"stdio_ps_locked_unveil\":true}");
	return 0;
}

static int wait_child(pid_t pid)
{
	int status;
	require(waitpid(pid, &status, 0) == pid);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv)
{
	char *const env[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LANG=C", "LC_ALL=C", NULL};
	if (argc == 2 && !strcmp(argv[1], "hold")) {
		for (;;) pause();
	}
	if (argc == 2 && !strcmp(argv[1], "exit")) return 0;
	if (argc == 2 && !strcmp(argv[1], "scan")) return scan();
	require(argc == 1 && geteuid() == 0);
	owner = getpid();
	require(!atexit(cleanup));
	for (int i = 0; i < 4; i++) {
		owned[i] = fork();
		require(owned[i] != -1);
		if (!owned[i]) {
			if (i == 1) drop();
			char *const args[] = {DIR "/arxsvcprobe", i == 3 ? "exit" : "hold", NULL};
			execve(args[0], args, env);
			_exit(1);
		}
	}
	/* Ensure exec occurred before stopping or sampling, with a bounded poll. */
	for (int retry = 0;; retry++) {
		int ready = 0;
		for (int i = 0; i < 4; i++) {
			int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, owned[i], sizeof(struct kinfo_proc), 1};
			struct kinfo_proc p;
			size_t size = sizeof(p);
			require(!sysctl(mib, 6, &p, &size, NULL, 0));
			ready += size == sizeof(p) && !strcmp(p.p_comm, "arxsvcprobe") &&
			    (i != 3 || (p.p_stat == SDEAD && (p.p_psflags & PS_ZOMBIE)));
		}
		if (ready == 4) break;
		require(retry < 100);
		usleep(20000);
	}
	require(!kill(owned[2], SIGSTOP));
	int status;
	require(waitpid(owned[2], &status, WUNTRACED) == owned[2] && WIFSTOPPED(status));
	pid_t child = fork();
	require(child != -1);
	if (!child) {
		drop();
		char *const args[] = {DIR "/probe", "scan", NULL};
		execve(args[0], args, env);
		_exit(1);
	}
	require(wait_child(child));
	int fds[2];
	require(!pipe(fds));
	child = fork();
	require(child != -1);
	if (!child) {
		close(fds[0]);
		require(dup2(fds[1], STDOUT_FILENO) != -1);
		close(fds[1]);
		drop();
		char *const args[] = {"/bin/ps", "-A", "-o", "state=,ucomm=", NULL};
		execve(args[0], args, env);
		_exit(1);
	}
	close(fds[1]);
	FILE *in = fdopen(fds[0], "r");
	require(in != NULL);
	char line[4098], state[32], name[4098];
	unsigned lines = 0, total = 0, stopped = 0, zombies = 0;
	while (fgets(line, sizeof(line), in)) {
		require(++lines <= CAP && strchr(line, '\n'));
		require(sscanf(line, "%31s %4097s", state, name) == 2);
		if (strcmp(name, "arxsvcprobe")) continue;
		total++;
		stopped += state[0] == 'T';
		zombies += state[0] == 'Z';
	}
	require(!ferror(in));
	fclose(in);
	require(wait_child(child));
	require(total == 4 && stopped == 1 && zombies == 1);
	puts("{\"fixed_ps_cross_uid\":true,\"ps_agrees_with_kernel_fixture\":true,\"accounting_name_is_not_service_identity\":true}");
	return 0;
}
