/* SPDX-License-Identifier: BSD-3-Clause */
#include "store-open.h"
#include "store-platform.h"
#include "watchdog.h"
#include <stddef.h>

static int same(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode &&
	    a->size == b->size && a->links == b->links &&
	    a->mtime_seconds == b->mtime_seconds && a->mtime_nanoseconds == b->mtime_nanoseconds &&
	    a->ctime_seconds == b->ctime_seconds && a->ctime_nanoseconds == b->ctime_nanoseconds;
}

static int directory(const struct arx_guardian_store_metadata *info, unsigned int mode)
{
	return info->kind == ARX_GUARDIAN_STORE_DIRECTORY && !info->owner && !info->group &&
	    info->mode == mode && info->links && info->mtime_nanoseconds >= 0 &&
	    info->mtime_nanoseconds < 1000000000 && info->ctime_nanoseconds >= 0 &&
	    info->ctime_nanoseconds < 1000000000;
}

static int empty(const struct arx_guardian_store_owner *owner)
{
	int i;
	if (owner == NULL || owner->phase != ARX_GUARDIAN_STORE_NEW) return 0;
	for (i = 0; i < 4; i++) if (owner->descriptors[i] != -1) return 0;
	return 1;
}

static void unsafe(struct arx_guardian_watchdog *watchdog)
{ if (watchdog != NULL) watchdog->phase = ARX_GUARDIAN_UNSAFE; }

static int close_owned(struct arx_guardian_store_owner *owner, int leaf,
    struct arx_guardian_watchdog *watchdog)
{
	int i, failed = 0;
	for (i = leaf; i >= 0; i--) if (owner->descriptors[i] >= 0) {
		if (arx_guardian_store_close(owner->descriptors[i])) { unsafe(watchdog); failed = 1; }
		else owner->descriptors[i] = -1;
	}
	return failed ? -1 : 0;
}

static int acquire(struct arx_guardian_store_owner *owner, struct arx_guardian_watchdog *watchdog)
{
	struct arx_guardian_store_metadata chain[4], observed;
	int i;
	if (!empty(owner)) return -1;
	owner->phase = ARX_GUARDIAN_STORE_UNSAFE;
	owner->descriptors[0] = arx_guardian_path_root();
	if (owner->descriptors[0] < 3 || arx_guardian_store_stat(owner->descriptors[0], &chain[0]) ||
	    !directory(&chain[0], 0755)) goto fail;
	for (i = 1; i < 4; i++) {
		if (arx_guardian_path_name(owner->descriptors[i - 1], (enum arx_guardian_path_slot)i, &chain[i]) ||
		    !directory(&chain[i], i == 3 ? 0700 : 0755) || chain[i].device != chain[0].device) goto fail;
		owner->descriptors[i] = arx_guardian_path_open(owner->descriptors[i - 1], (enum arx_guardian_path_slot)i);
		if (owner->descriptors[i] < 3 || arx_guardian_store_stat(owner->descriptors[i], &observed) ||
		    !same(&chain[i], &observed)) goto fail;
	}
	/* Keep the complete chain pinned while checking every final name and FD. */
	for (i = 3; i >= 0; i--) {
		if (arx_guardian_store_stat(owner->descriptors[i], &observed) || !same(&chain[i], &observed)) goto fail;
		if (i && (arx_guardian_path_name(owner->descriptors[i - 1], (enum arx_guardian_path_slot)i, &observed) ||
		    !same(&chain[i], &observed))) goto fail;
	}
	if (close_owned(owner, 2, watchdog)) {
		/* Those ancestor numbers are uncertain: do not close them a second time. */
		if (!arx_guardian_store_close(owner->descriptors[3])) owner->descriptors[3] = -1;
		return -1;
	}
	owner->phase = ARX_GUARDIAN_STORE_OPEN;
	return 0;
fail:
	unsafe(watchdog);
	(void)close_owned(owner, 3, watchdog);
	return -1;
}

int arx_guardian_store_acquire(struct arx_guardian_store_owner *owner)
{ return acquire(owner, NULL); }

int arx_guardian_store_acquire_admitted(struct arx_guardian_store_owner *owner,
    struct arx_guardian_watchdog *watchdog)
{
	if (watchdog == NULL || watchdog->phase != ARX_GUARDIAN_COMMITTING || watchdog->progress) return -1;
	return acquire(owner, watchdog);
}

int arx_guardian_store_release(struct arx_guardian_store_owner *owner)
{
	if (owner == NULL || owner->phase != ARX_GUARDIAN_STORE_OPEN ||
	    owner->descriptors[0] != -1 || owner->descriptors[1] != -1 ||
	    owner->descriptors[2] != -1 || owner->descriptors[3] < 3) return -1;
	owner->phase = ARX_GUARDIAN_STORE_UNSAFE;
	if (close_owned(owner, 3, NULL)) return -1;
	owner->phase = ARX_GUARDIAN_STORE_CLOSED;
	return 0;
}
