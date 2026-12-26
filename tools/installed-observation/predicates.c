/* SPDX-License-Identifier: BSD-3-Clause */
/* Native unit test, never installed. The test executable has no service path. */
#define main sampler_main
#include "../../native/service-readiness/readiness.c"
#undef main
#include <assert.h>
#include <stdio.h>

int
main(void)
{
	const uid_t u = 32762;
	assert(allowed(u,u,u,u,u,u,0,0));
	assert(allowed(u,u,u,u,u,u,1,u));
	assert(!allowed(u,u,0,u,u,u,1,u));
	assert(!allowed(u,u,u,u,u,0,1,u));
	assert(!allowed(u,u,u,u,u,u,1,0));
	assert(!allowed(u,u,u,u,u,u,2,u));
	assert(!allowed(u,u,u,u,u,u,-1,u));
	const struct stat image = { .st_ino = 12, .st_dev = 5 };
	for (size_t i = 0; i < 11; i++) {
		const struct check *c = &checks[i];
		struct kinfo_file *f = &rows[1];
		memset(rows, 0, sizeof(rows[0]) * 2);
		rows[0].fd_fd = KERN_FILE_TEXT;
		rows[0].va_fileid = 12;
		rows[0].va_fsid = 5;
		rows[0].p_pid = 42;
		f->f_type = DTYPE_SOCKET;
		f->fd_fd = 3;
		f->p_pid = 42;
		f->so_type = c->type;
		if (c->path) {
			f->so_family = AF_UNIX;
			strlcpy(f->unp_path, c->path, sizeof(f->unp_path));
		} else {
			f->so_family = AF_INET;
			f->so_protocol = c->type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
			f->inp_lport = htons(c->port);
			f->t_state = TCPS_LISTEN;
		}
		assert(observe(c, &image, 2) == '1');
		f->p_pid++;
		assert(observe(c, &image, 2) == '0');
		f->p_pid--;
		rows[0].va_fsid++;
		assert(observe(c, &image, 2) == '?');
		rows[0].va_fsid--;
		if (!c->path && c->type == SOCK_STREAM) {
			f->t_state = TCPS_ESTABLISHED;
			assert(observe(c, &image, 2) == '0');
			f->t_state = TCPS_LISTEN;
		}
		f->inp_lport = htons(65000);
		f->unp_path[0] = '!';
		assert(observe(c, &image, 2) == '0');
	}
	puts("11 endpoint match and refusal groups passed");
	return 0;
}
