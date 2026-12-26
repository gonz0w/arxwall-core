/* SPDX-License-Identifier: BSD-3-Clause */
/* One unprivileged OpenBSD 8.0 file-table sample. No network operations. */
#include <sys/types.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

struct check {
	const char *image;
	const char *path;
	uint32_t type;
	int port;
};

static const struct check checks[] = {
	{"/usr/sbin/dhcpd", NULL, SOCK_DGRAM, 67},
	{"/sbin/dhcpleased", "/dev/dhcpleased.sock", SOCK_STREAM, 0},
	{"/sbin/iked", "/var/run/iked.sock", SOCK_STREAM, 0},
	{"/usr/sbin/nsd", NULL, SOCK_STREAM, 53},
	{"/usr/sbin/rad", "/var/run/rad.sock", SOCK_STREAM, 0},
	{"/usr/sbin/relayd", "/var/run/relayd.sock", SOCK_STREAM, 0},
	{"/sbin/slaacd", "/dev/slaacd.sock", SOCK_STREAM, 0},
	{"/usr/sbin/sshd", NULL, SOCK_STREAM, 22},
	{"/usr/sbin/syslogd", "/dev/log", SOCK_DGRAM, 0},
	{"/usr/sbin/unbound", NULL, SOCK_STREAM, 53},
	{"/sbin/unwind", "/dev/unwind.sock", SOCK_STREAM, 0},
};
_Static_assert(sizeof(checks)/sizeof(checks[0]) == 11, "frame version");
static struct kinfo_file rows[8192];

static int
matches(const struct check *c, const struct kinfo_file *f)
{
	if (f->fd_fd < 0 || f->f_type != DTYPE_SOCKET || f->so_type != c->type)
		return 0;
	if (c->path)
		return f->so_family == AF_UNIX &&
		    !strncmp(c->path, f->unp_path, sizeof(f->unp_path));
	if ((f->so_family != AF_INET && f->so_family != AF_INET6) ||
	    f->inp_lport != htons(c->port))
		return 0;
	return c->type == SOCK_DGRAM ? f->so_protocol == IPPROTO_UDP :
	    f->so_protocol == IPPROTO_TCP && f->t_state == TCPS_LISTEN;
}

static char
observe(const struct check *c, const struct stat *s, size_t n)
{
	char result = '?';
	uint32_t owner = 0;

	/* BYPID emits each text record before that process's descriptors. */
	for (size_t i = 0; i < n; i++) {
		const struct kinfo_file *f = &rows[i];
		if (f->fd_fd == KERN_FILE_TEXT) {
			owner = 0;
			if (f->va_fileid == s->st_ino &&
			    f->va_fsid == (uint32_t)s->st_dev) {
				owner = f->p_pid;
				result = '0';
			}
		} else if (owner && owner == f->p_pid && matches(c, f))
			return '1';
	}
	return result;
}

static int
allowed(uid_t r, uid_t e, uid_t saved, gid_t gr, gid_t ge, gid_t gs,
    int n, gid_t group)
{
	return r == 32762 && e == r && saved == r &&
	    gr == r && ge == r && gs == r &&
	    (n == 0 || (n == 1 && group == gr));
}

int
main(int argc, char **argv)
{
	int mib[] = {CTL_KERN, KERN_FILE, KERN_FILE_BYPID, -1,
	    sizeof(rows[0]), 8192};
	size_t size = sizeof(rows);
	char frame[] = "AXR1???????????\n";
	struct utsname u;
	uid_t r, e, saved;
	gid_t gr, ge, gs, group = 0;
	int n = getgroups(1, &group);
	struct stat images[11];
	(void)argv;

	if (argc != 1 || issetugid() || getresuid(&r, &e, &saved) ||
	    getresgid(&gr, &ge, &gs) ||
	    !allowed(r, e, saved, gr, ge, gs, n, group) ||
	    uname(&u) || strcmp(u.release, "8.0") || strcmp(u.machine, "amd64"))
		return 1;
	closefrom(3);
	for (size_t i = 0; i < 11; i++) {
		struct stat *s = &images[i];
		if (lstat(checks[i].image, s) || !S_ISREG(s->st_mode) ||
		    s->st_uid || (s->st_mode & 0022) || !(s->st_mode & 0111))
			s->st_ino = 0;
	}
	if (sysctl(mib, 6, rows, &size, NULL, 0) || !size ||
	    size > sizeof(rows) || size % sizeof(rows[0]) || pledge("stdio", NULL))
		return 2;
	for (size_t i = 0; i < 11; i++)
		if (images[i].st_ino)
			frame[4+i] = observe(&checks[i], &images[i], size/sizeof(rows[0]));
	explicit_bzero(rows, sizeof(rows));
	return write(1, frame, sizeof(frame)-1) != sizeof(frame)-1;
}
