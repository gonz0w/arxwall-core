/* SPDX-License-Identifier: BSD-3-Clause */
#include "install.h"
#include "network.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CONFIG "/etc/arxwall/network"
#define RUN "/var/run/arxwall-network"
#define RECORD (ARX_GUARDIAN_V2_SELECTOR_BYTES + 32)

/* The sealed compiler emits canonical JSON with a single profile member.
 * Escaped quotes inside JSON strings cannot match this literal. */
int
arx_network_managed(const unsigned char *policy, size_t size)
{
	static const char profile[] = "\"profile\":\"openbsd-8.0-managed-static-v1\"";
	return memmem(policy, size, profile, sizeof(profile)-1) != NULL;
}

/* Only the boot owner enables the protocol. Never let a plan opt the
 * appliance into management, or switch it out underneath the supervisor. */
int
arx_network_boot(struct arx_guardian_install_owner *o)
{
	struct stat s;
	if (lstat(CONFIG, &s)) return errno == ENOENT && !o->network_required ? 0 : -1;
	if (!S_ISDIR(s.st_mode) || s.st_uid || s.st_gid ||
	    (s.st_mode & 07777) != 0700 || mkdir(RUN, 0700)) return -1;
	o->network_enabled = 1;
	return arx_network_publish(o);
}

static void
request(const struct arx_guardian_install_owner *o, unsigned char *buf)
{
	const struct arx_guardian_v2_selection *s = &o->v2_selection;
	memcpy(buf, s->selector, sizeof(s->selector));
	/* Pending manifests retain the previous confirmed revision. The armed
	 * record names the candidate. Terminal and boot use the selected one. */
	memcpy(buf + sizeof(s->selector),
	    s->kind == 'P' ? s->manifest + 544 + 176 : s->revision, 32);
}

int
arx_network_publish(const struct arx_guardian_install_owner *o)
{
	unsigned char data[RECORD];
	request(o, data);
	int fd = open(RUN "/next", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
	if (fd < 0) return -1;
	int ok = write(fd, data, sizeof(data)) == (ssize_t)sizeof(data);
	if (close(fd) || !ok || rename(RUN "/next", RUN "/request")) {
		(void)unlink(RUN "/next");
		return -1;
	}
	return 0;
}

/* An acknowledgement cannot outlive its owner or authorize a different
 * attempt. This is a veto only. LAN verification and the deadline still apply. */
int
arx_network_ready(const struct arx_guardian_install_owner *o)
{
	unsigned char data[RECORD], expected[RECORD];
	struct stat s;
	if (!o->network_enabled) return 1;
	request(o, expected);
	int lock = open(RUN "/lock", O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
	if (lock < 0) return 0;
	int held = flock(lock, LOCK_EX|LOCK_NB) < 0 && errno == EWOULDBLOCK;
	if (close(lock) || !held) return 0;
	int fd = open(RUN "/ready", O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
	if (fd < 0) return 0;
	time_t now = time(NULL);
	int ok = !fstat(fd, &s) && S_ISREG(s.st_mode) && !s.st_uid && !s.st_gid &&
	    (s.st_mode & 07777) == 0600 && s.st_nlink == 1 &&
	    s.st_size == (off_t)sizeof(data) && s.st_mtime <= now &&
	    now-s.st_mtime <= (o->v2_selection.kind == 'P' ? 5 : 20) &&
	    read(fd, data, sizeof(data)) == (ssize_t)sizeof(data) &&
	    !memcmp(data, expected, sizeof(data));
	return !close(fd) && ok;
}

int
arx_network_plan(const struct arx_guardian_install_owner *o,
    const unsigned char *policy, size_t size, const unsigned char *revision)
{
	char path[128], hex[65];
	struct stat s;
	int managed = arx_network_managed(policy, size);
	if (!o->network_enabled) return managed ? -1 : 0;
	if (!managed || !arx_network_ready(o)) return -1;
	for (int i = 0; i < 32; i++)
		(void)snprintf(hex + 2*i, 3, "%02x", revision[i]);
	(void)snprintf(path, sizeof(path), CONFIG "/%s.json", hex);
	return !lstat(path, &s) && S_ISREG(s.st_mode) && !s.st_uid && !s.st_gid &&
	    (s.st_mode & 07777) == 0600 && s.st_nlink == 1 ? 0 : -1;
}

/* Directory sync is the last completed progress before verification. No
 * idle feeds here. A lost supervisor or failed restoration retains the
 * armed watchdog and leaves the durable terminal for recovery-first boot. */
int
arx_network_settle(const struct arx_guardian_install_owner *o)
{
	if (o->v2_selection.kind != 'T' || arx_network_publish(o)) return -1;
	for (int i = 0; i < 80; i++) {
		if (arx_network_ready(o)) return 0;
		if (poll(NULL, 0, 100) < 0) break;
	}
	return -1;
}
