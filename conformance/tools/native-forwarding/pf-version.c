/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed disposable main-ruleset observer; not a product helper. */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct pfioc_queue query;
	uid_t real_uid, effective_uid, saved_uid;
	gid_t real_gid, effective_gid, saved_gid;
	int fd, flags, descriptor_flags;

	(void)argv;
	if (argc != 1 || getuid() != 0 || geteuid() != 0) {
		fputs("fixed root bootstrap required\n", stderr);
		return 1;
	}
	fd = open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd == -1)
		return 1;
	/* Keep only the read descriptor; no saved root identity or extra groups. */
	if (setgroups(0, NULL) == -1 || setresgid(65534, 65534, 65534) == -1 ||
	    setresuid(65534, 65534, 65534) == -1 ||
	    getresuid(&real_uid, &effective_uid, &saved_uid) == -1 ||
	    getresgid(&real_gid, &effective_gid, &saved_gid) == -1 ||
	    real_uid != 65534 || effective_uid != 65534 || saved_uid != 65534 ||
	    real_gid != 65534 || effective_gid != 65534 || saved_gid != 65534 ||
	    getgroups(0, NULL) != 0)
		goto fail;
	flags = fcntl(fd, F_GETFL);
	descriptor_flags = fcntl(fd, F_GETFD);
	if (flags == -1 || (flags & O_ACCMODE) != O_RDONLY ||
	    descriptor_flags == -1 || (descriptor_flags & FD_CLOEXEC) == 0)
		goto fail;
	memset(&query, 0, sizeof(query));
	/* Unlike DIOCGETRULES, this returns the active main-ruleset version,
	 * including with zero queues, without allocating a reader transaction. */
	if (ioctl(fd, DIOCGETQUEUES, &query) == -1)
		goto fail;
	if (close(fd) == -1)
		return 1;
	printf("{\"version\":1,\"scope\":\"main-ruleset\",\"generation\":%" PRIu32
	    ",\"queue_count\":%u,\"uid\":65534,\"gid\":65534,\"groups\":0,"
	    "\"read_only\":true,\"close_on_exec\":true,\"descriptor_closed\":true}\n",
	    query.ticket, query.nr);
	return ferror(stdout) ? 1 : 0;
fail:
	(void)close(fd);
	return 1;
}
