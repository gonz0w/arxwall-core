/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed disposable architecture probe; not a product collector. */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void require(int ok) { if (!ok) _exit(71); }

int main(int argc, char **argv, char **env) {
	uid_t ru, eu, su;
	gid_t rg, eg, sg;
	struct rlimit limit;
	struct pfioc_rule rules = {0};
	char block[4096];
	int fd;
	require(argc == 2 && env[0] && env[1] && !env[2]);
	require(!strcmp(env[0], "LANG=C") && !strcmp(env[1], "LC_ALL=C"));
	require(!getresuid(&ru, &eu, &su) && ru == 32765 && eu == ru && su == ru);
	require(!getresgid(&rg, &eg, &sg) && rg == 32765 && eg == rg && sg == rg);
	require(getgroups(0, NULL) == 0 && setuid(0) == -1 && errno == EPERM);
	require(!getrlimit(RLIMIT_NOFILE, &limit) && limit.rlim_cur == 128 && limit.rlim_max == 128);
	require(!getrlimit(RLIMIT_CORE, &limit) && limit.rlim_cur == 0 && limit.rlim_max == 0);
	require(getdtablecount() == 4 && (fcntl(3, F_GETFL) & O_ACCMODE) == O_RDONLY);
	/* A read succeeds before the new image establishes its own unveil: exec
	 * resets the inherited view. chroot still confines this path to the jail. */
	fd = open("/sentinel", O_RDONLY | O_NOFOLLOW);
	require(fd >= 0 && !close(fd));
	require(open("/etc/hosts", O_RDONLY) == -1 && errno == ENOENT);
	require(!unveil("/worker", "") && !unveil(NULL, NULL));
	require(open("/sentinel", O_RDONLY) == -1 && errno == ENOENT);
	require(ioctl(3, DIOCSTOP, NULL) == -1 && errno == EACCES);
	require(!ioctl(3, DIOCGETRULES, &rules));
	require(!ioctl(3, DIOCXEND, &rules.ticket));
	if (!strcmp(argv[1], "stall")) for (;;) pause();
	require(!close(3));
	require(fcntl(3, F_GETFD) == -1 && errno == EBADF);
	require(!pledge("stdio", NULL));
	if (!strcmp(argv[1], "flood")) {
		memset(block, 'x', sizeof(block));
		for (;;) if (write(1, block, sizeof(block)) <= 0) _exit(71);
	}
	if (!strcmp(argv[1], "partial")) {
		require(write(1, "worker-", 7) == 7);
		_exit(0);
	}
	require(write(1, "worker-boundary-ok\n", 19) == 19);
	_exit(!strcmp(argv[1], "failed-exit") ? 71 : 0);
}
