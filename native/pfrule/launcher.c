/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed foreground one-shot entry; no service installation or caller options. */
#include "startup.h"
#include <sys/types.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <unistd.h>

static void require(int ok) { if (!ok) _exit(71); }
int main(int argc, char **argv) {
	struct arx_rule_startup state;
	struct rlimit files = {128,128}, core = {0,0}, processes = {32,32};
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	int null;
	char *child[] = {"/worker", "--supervise", NULL};
	char *env[] = {"LANG=C", "LC_ALL=C", NULL};
	(void)argv;
	require(argc == 1 && !getuid() && !geteuid());
	closefrom(3);
	require(!setrlimit(RLIMIT_NOFILE,&files) && !setrlimit(RLIMIT_CORE,&core) && !setrlimit(RLIMIT_NPROC,&processes));
	require(open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW) == 3);
	null = open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	require(null >= 4 && dup2(null,0) == 0 && dup2(null,2) == 2 && !close(null));
	require(!arx_rule_startup_open(&state) && !arx_rule_startup_enter(&state));
	if (state.owner != 4) {
		require(dup2(state.owner,4) == 4 && !close(state.owner));
		state.owner = 4;
	}
	closefrom(5);
	require(!setgroups(0,NULL) && !setresgid(32765,32765,32765) && !setresuid(32765,32765,32765));
	require(!getresuid(&ru,&eu,&su) && ru == 32765 && eu == ru && su == ru);
	require(!getresgid(&rg,&eg,&sg) && rg == 32765 && eg == rg && sg == rg && !getgroups(0,NULL));
	require(getdtablecount() == 5 && !fcntl(3,F_SETFD,0) && !fcntl(4,F_SETFD,0));
	require(!unveil("/worker","x") && !unveil(NULL,NULL) && !pledge("stdio exec",NULL));
	execve("/worker",child,env);
	_exit(71);
}
