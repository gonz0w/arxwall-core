/* SPDX-License-Identifier: BSD-3-Clause */
#include "commit.h"
#include "admission.h"
#include "records-private.h"
#include <stddef.h>
#include <string.h>

static int same(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode &&
	    a->size == b->size && a->links == b->links &&
	    a->mtime_seconds == b->mtime_seconds && a->mtime_nanoseconds == b->mtime_nanoseconds &&
	    a->ctime_seconds == b->ctime_seconds && a->ctime_nanoseconds == b->ctime_nanoseconds;
}
static int identity(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode && a->links == b->links;
}
static int protected_directory(const struct arx_guardian_store_metadata *info)
{
	return info->kind == ARX_GUARDIAN_STORE_DIRECTORY && !info->owner && !info->group &&
	    info->mode == 0700 && info->links && info->mtime_nanoseconds >= 0 &&
	    info->mtime_nanoseconds < 1000000000 && info->ctime_nanoseconds >= 0 &&
	    info->ctime_nanoseconds < 1000000000;
}
static int file(const struct arx_guardian_store_metadata *info, uint64_t size, uint64_t device)
{
	return info->kind == ARX_GUARDIAN_STORE_REGULAR && !info->owner && !info->group &&
	    info->mode == 0600 && info->links == 1 && info->size == size && info->device == device &&
	    info->mtime_nanoseconds >= 0 && info->mtime_nanoseconds < 1000000000 &&
	    info->ctime_nanoseconds >= 0 && info->ctime_nanoseconds < 1000000000;
}
static int fresh(const struct arx_guardian_commit_owner *owner)
{
	int i;
	if (owner == NULL || owner->phase != ARX_GUARDIAN_COMMIT_NEW || owner->scratch != -1 ||
	    owner->directory.phase != ARX_GUARDIAN_STORE_NEW ||
	    owner->pending.phase != ARX_GUARDIAN_PENDING_NEW || owner->pending.store != -1 ||
	    owner->pending.unresolved_file != -1) return 0;
	for (i = 0; i < 4; i++) if (owner->directory.descriptors[i] != -1) return 0;
	return 1;
}
static int release(struct arx_guardian_commit_owner *owner)
{
	int result = arx_guardian_store_release(&owner->directory);
	if (!result) owner->pending.store = -1;
	return result;
}

int arx_guardian_commit_settle(struct arx_guardian_commit_owner *owner,
    struct arx_guardian_watchdog *watchdog)
{
	struct arx_guardian_record armed, head, observed_record;
	struct arx_guardian_store_metadata directory, empty, written, observed;
	unsigned char armed_raw[368], old_raw[368], candidate[368], observed_raw[368];
	uint64_t sequence;
	int i, close_attempted = 0;
	if (!fresh(owner) || watchdog == NULL || watchdog->phase != ARX_GUARDIAN_COMMITTING ||
	    watchdog->progress != 0) return -1;
	owner->phase = ARX_GUARDIAN_COMMIT_UNSAFE;
	if (arx_guardian_store_acquire_admitted(&owner->directory, watchdog)) goto fail;
	owner->pending.store = owner->directory.descriptors[3];
	if (arx_guardian_records_pair(&owner->pending, &armed, &head, armed_raw, old_raw, watchdog) !=
	    ARX_GUARDIAN_RECOVERY_PREVIOUS || arx_guardian_store_stat(owner->pending.store, &directory) ||
	    !protected_directory(&directory)) goto fail;
	memcpy(candidate, armed_raw, sizeof(candidate)); memcpy(candidate, "ARXCF01\n", 8);
	sequence = armed.sequence + 1;
	for (i = 47; i >= 40; i--) { candidate[i] = (unsigned char)sequence; sequence >>= 8; }
	owner->scratch = arx_guardian_commit_open(owner->pending.store);
	if (owner->scratch < 3 || arx_guardian_store_stat(owner->scratch, &empty) ||
	    !file(&empty, 0, directory.device) ||
	    arx_guardian_commit_bytes(owner->scratch, candidate, sizeof(candidate)) != (ssize_t)sizeof(candidate) ||
	    arx_guardian_store_stat(owner->scratch, &written) || !file(&written, sizeof(candidate), directory.device) ||
	    !identity(&empty, &written) ||
	    arx_guardian_store_bytes(owner->scratch, observed_raw, sizeof(observed_raw)) != (ssize_t)sizeof(observed_raw) ||
	    memcmp(candidate, observed_raw, sizeof(candidate)) || arx_guardian_commit_file_sync(owner->scratch) ||
	    arx_guardian_store_stat(owner->scratch, &observed) || !same(&written, &observed) ||
	    arx_guardian_watchdog_progress(watchdog, ARX_GUARDIAN_FILE_SYNCED)) goto fail;
	close_attempted = 1;
	if (arx_guardian_store_close(owner->scratch)) goto fail;
	owner->scratch = -1;
	if (arx_guardian_store_name(owner->pending.store, ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD, &observed) ||
	    !same(&written, &observed) ||
	    arx_guardian_record_read(&owner->pending, ARX_GUARDIAN_ARMED_RECORD, &observed_record, observed_raw, watchdog) ||
	    memcmp(armed_raw, observed_raw, sizeof(armed_raw)) ||
	    arx_guardian_record_read(&owner->pending, ARX_GUARDIAN_AUTHORITY_RECORD, &observed_record, observed_raw, watchdog) ||
	    memcmp(old_raw, observed_raw, sizeof(old_raw)) ||
	    arx_guardian_commit_publish(owner->pending.store) ||
	    arx_guardian_watchdog_progress(watchdog, ARX_GUARDIAN_NAMESPACE_PUBLISHED) ||
	    arx_guardian_commit_directory_sync(owner->pending.store) ||
	    arx_guardian_watchdog_progress(watchdog, ARX_GUARDIAN_DIRECTORY_SYNCED) ||
	    arx_guardian_record_read(&owner->pending, ARX_GUARDIAN_AUTHORITY_RECORD, &observed_record, observed_raw, watchdog) ||
	    memcmp(candidate, observed_raw, sizeof(candidate)) ||
	    arx_guardian_store_stat(owner->pending.store, &observed) || !protected_directory(&observed) ||
	    !identity(&directory, &observed)) goto fail;
	/* Stop at storage progress3. No installed-policy verifier or confirmed
	 * success/disarm authority is created by readable candidate bytes. */
	if (release(owner)) goto fail;
	owner->phase = ARX_GUARDIAN_STORAGE_SETTLED;
	return 0;
fail:
	/* Stop feeds before potentially blocking cleanup. Never race rollback with
	 * uncertain writes; a qualified reset/boot may later select candidate intent. */
	arx_guardian_watchdog_uncertain(watchdog);
	if (owner->scratch >= 0 && !close_attempted) {
		if (!arx_guardian_store_close(owner->scratch)) owner->scratch = -1;
	}
	if (owner->directory.phase == ARX_GUARDIAN_STORE_OPEN) (void)release(owner);
	return -1;
}

int arx_guardian_installed_commit(struct arx_guardian_commit_owner *owner,
    struct arx_guardian_watchdog *watchdog)
{
	if (arx_guardian_installed_admission()) return -1;
	return arx_guardian_commit_settle(owner, watchdog);
}
