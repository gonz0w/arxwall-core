/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable descriptor enforcement probe; never part of the helper. */
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
	struct pf_status before, after;
	int fd = open("/dev/pf", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd == -1) return 1;
	memset(&before, 0, sizeof(before));
	memset(&after, 0, sizeof(after));
	if (ioctl(fd, DIOCGETSTATUS, &before)) return 1;
	/* The kernel's read-descriptor gate must reject this before mutation. */
	if (ioctl(fd, DIOCSTOP, NULL) != -1 || errno != EACCES) return 1;
	if (ioctl(fd, DIOCGETSTATUS, &after) || before.running != after.running) return 1;
	close(fd);
	puts("{\"readonly_mutation_denied\":true,\"enabled_unchanged\":true}");
	return 0;
}
