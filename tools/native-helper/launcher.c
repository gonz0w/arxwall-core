/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable native test launcher, not an installed privileged service. */
#include <sys/resource.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
	struct rlimit files = {128, 128}, core = {0, 0};
	char *env[] = {"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LANG=C", "LC_ALL=C",
	    "TZ=UTC", "TMPDIR=/tmp", "ARX_HELPER_CHILD=1", NULL};
	(void)argc;
	if (setrlimit(RLIMIT_NOFILE, &files) || setrlimit(RLIMIT_CORE, &core)) return 71;
	closefrom(3);
	argv[0] = "/home/arxwall-helper/helper.test";
	execve(argv[0], argv, env);
	perror("native test exec");
	return 71;
}
