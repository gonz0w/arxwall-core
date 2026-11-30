/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_RUN_PLATFORM_H
#define ARX_GUARDIAN_RUN_PLATFORM_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define ARX_GUARDIAN_INTENT_PATH "/var/run/arxwall-guardian/intent.sock"
#define ARX_GUARDIAN_INTENT_IO_MAX 4096U
/* Concrete fixed endpoint resource history, not an authority/freshness proof.
 * Initialize all four FD slots -1, everything else0. runtime is bootstrap-only:
 * retain its original number after known close, distinguished by runtime_closed.
 * No listener may be born while runtime is live/uncertain; live peak stays3.
 * No syscall/provider table. */
struct arx_guardian_run_io {
 int runtime,directory,listener,peer,attempted,unsafe,bound,name_attempted,name_retired;
 int runtime_closed,creation_attempted,created,directory_ready;
 unsigned close_attempted;
 uint32_t uid,gid;
 uint64_t directory_device,directory_inode,socket_device,socket_inode;
};
int arx_guardian_run_io_open(struct arx_guardian_run_io *);
/*1 actual admitted peer,0 no peer yet,-1 refusal/unknown. Acquisitions retain
 * partial descriptors before checking them; wrong/unknown credentials refuse. */
int arx_guardian_run_io_accept(struct arx_guardian_run_io *);
/* Own peer only; -2 means would-block/interrupted,0EOF,-1refused/unknown.
 * No ancillary descriptor is accepted. Never an arbitrary FD/path operation. */
ssize_t arx_guardian_run_io_read(struct arx_guardian_run_io *,unsigned char *,size_t);
ssize_t arx_guardian_run_io_write(struct arx_guardian_run_io *,const unsigned char *,size_t);
int arx_guardian_run_io_close_peer(struct arx_guardian_run_io *);
/* Revoke at caller first. Known own name only; no foreign/stale-name cleanup.
 * Once-close uncertainty is retained and is never retried by number. */
int arx_guardian_run_io_stop(struct arx_guardian_run_io *);
int arx_guardian_run_io_retired(const struct arx_guardian_run_io *);
/* Read only configurable flags through the SAME retained listener. No FD
 * import/open/close, arbitrary ioctl selector, interface mutation or new role. */
int arx_guardian_run_io_flags(struct arx_guardian_run_io *,const char *,uint32_t *);
#endif
