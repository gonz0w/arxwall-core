/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include "records-private.h"
#include "store-open.h"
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

static int read_initial(struct arx_guardian_pending *owner,
    struct arx_guardian_recovery_intent *intent)
{
	struct arx_guardian_store_metadata before, after, name;
	struct arx_guardian_record head;
	owner->phase = ARX_GUARDIAN_PENDING_UNSAFE;
	if (arx_guardian_store_stat(owner->store, &before) ||
	    before.kind != ARX_GUARDIAN_STORE_DIRECTORY || before.owner || before.group ||
	    before.mode != 0700 || !before.links ||
	    arx_guardian_store_name(owner->store, ARX_GUARDIAN_AUTHORITY_RECORD, &name) ||
	    name.device != before.device ||
	    arx_guardian_record_read(owner, ARX_GUARDIAN_AUTHORITY_RECORD, &head, NULL, NULL) ||
	    !arx_guardian_record_initial(&head) ||
	    arx_guardian_store_armed_missing(owner->store) != 1 ||
	    arx_guardian_store_stat(owner->store, &after) || !same(&before, &after)) return -1;
	/* This is protected structural intent only. No fresh-image or installed-map
	 * authority is reconstructed from the serialized record or missing name. */
	intent->choice = ARX_GUARDIAN_RECOVERY_INITIAL;
	memcpy(intent->persisted_epoch, head.epoch, 32);
	memcpy(intent->confirmed_commit, head.final_commit, 32);
	memcpy(intent->policy_revision, head.candidate_revision, 32);
	memcpy(intent->bundle_digest, head.candidate_bundle, 32);
	memcpy(intent->compiler_profile, head.profile, 64);
	owner->phase = ARX_GUARDIAN_PENDING_SELECTED;
	return 0;
}

static int read_boot(struct arx_guardian_pending *owner,
    struct arx_guardian_recovery_intent *intent)
{
	int missing = arx_guardian_store_armed_missing(owner->store);
	memset(intent, 0, sizeof(*intent));
	if (missing == 0) return arx_guardian_pending_read(owner, intent);
	if (missing == 1) return read_initial(owner, intent);
	owner->phase = ARX_GUARDIAN_PENDING_UNSAFE;
	return -1;
}

static int nonzero(const unsigned char *bytes)
{
	unsigned char value = 0;
	for (size_t i = 0; i < 32; i++) value |= bytes[i];
	return value != 0;
}

static int read_administrator(struct arx_guardian_pending *owner,
    const struct arx_guardian_recovery_intent *intent, unsigned char *record)
{
	struct arx_guardian_store_metadata directory, name, opened, after, final;
	int valid;
	if (owner->phase != ARX_GUARDIAN_PENDING_SELECTED || owner->unresolved_file != -1)
		return -1;
	owner->phase = ARX_GUARDIAN_PENDING_UNSAFE;
	if (arx_guardian_store_stat(owner->store, &directory) ||
	    directory.kind != ARX_GUARDIAN_STORE_DIRECTORY || directory.owner || directory.group ||
	    directory.mode != 0700 || !directory.links ||
	    arx_guardian_store_name(owner->store, ARX_GUARDIAN_ADMINISTRATOR_VERIFIER, &name) ||
	    name.kind != ARX_GUARDIAN_STORE_REGULAR || name.owner || name.group ||
	    name.mode != 0600 || name.links != 1 || name.size != ARX_GUARDIAN_ADMINISTRATOR_BYTES ||
	    name.device != directory.device || name.mtime_nanoseconds < 0 ||
	    name.mtime_nanoseconds >= 1000000000 || name.ctime_nanoseconds < 0 ||
	    name.ctime_nanoseconds >= 1000000000) return -1;
	owner->unresolved_file = arx_guardian_store_open(owner->store,
	    ARX_GUARDIAN_ADMINISTRATOR_VERIFIER);
	if (owner->unresolved_file < 0) return -1;
	if (owner->unresolved_file < 3) {
		if (!arx_guardian_store_close(owner->unresolved_file)) owner->unresolved_file = -1;
		return -1;
	}
	valid = !arx_guardian_store_stat(owner->unresolved_file, &opened) && same(&name, &opened) &&
	    arx_guardian_initial_read(owner->unresolved_file, record, ARX_GUARDIAN_ADMINISTRATOR_BYTES, 0) ==
	    ARX_GUARDIAN_ADMINISTRATOR_BYTES &&
	    !arx_guardian_store_stat(owner->unresolved_file, &after) && same(&opened, &after);
	/* File-close uncertainty remains owned even when the directory can close. */
	if (arx_guardian_store_close(owner->unresolved_file)) return -1;
	owner->unresolved_file = -1;
	if (!valid || arx_guardian_store_name(owner->store, ARX_GUARDIAN_ADMINISTRATOR_VERIFIER, &final) ||
	    !same(&name, &final) || arx_guardian_store_stat(owner->store, &after) ||
	    !same(&directory, &after) || memcmp(record, "ARXAV01\n", 8) ||
	    memcmp(record + 8, intent->persisted_epoch, 32) || !nonzero(record + 8) ||
	    !nonzero(record + 40) || !nonzero(record + 72) ||
	    (intent->choice == ARX_GUARDIAN_RECOVERY_INITIAL &&
	    memcmp(record + 40, intent->confirmed_commit, 32))) return -1;
	owner->phase = ARX_GUARDIAN_PENDING_SELECTED;
	return 0;
}

static int prepare(struct arx_guardian_boot_owner *owner,
    struct arx_guardian_recovery_intent *intent, unsigned char *administrator)
{
	struct arx_guardian_recovery_intent selected;
	unsigned char record[ARX_GUARDIAN_ADMINISTRATOR_BYTES];
	int read_result, close_result, i;
	if (intent != NULL) memset(intent, 0, sizeof(*intent));
	if (administrator != NULL) memset(administrator, 0, ARX_GUARDIAN_ADMINISTRATOR_BYTES);
	/* Fixed installed gate has no positive issuer; no path operation precedes it. */
	if (arx_guardian_boot_admission() || owner == NULL || intent == NULL ||
	    owner->phase != ARX_GUARDIAN_BOOT_NEW || owner->directory.phase != ARX_GUARDIAN_STORE_NEW ||
	    owner->pending.phase != ARX_GUARDIAN_PENDING_NEW || owner->pending.store != -1 ||
	    owner->pending.unresolved_file != -1) return -1;
	for (i = 0; i < 4; i++) if (owner->directory.descriptors[i] != -1) return -1;
	owner->phase = ARX_GUARDIAN_BOOT_UNSAFE;
	if (arx_guardian_store_acquire(&owner->directory)) return -1;
	owner->pending.store = owner->directory.descriptors[3];
	read_result = read_boot(&owner->pending, &selected);
	if (!read_result && administrator != NULL)
		read_result = read_administrator(&owner->pending, &selected, record);
	close_result = arx_guardian_store_release(&owner->directory);
	if (!close_result) owner->pending.store = -1;
	if (read_result || close_result) return -1;
	*intent = selected;
	if (administrator != NULL) memcpy(administrator, record, sizeof(record));
	owner->phase = ARX_GUARDIAN_BOOT_PREPARED;
	return 0;
}

int arx_guardian_boot_prepare(struct arx_guardian_boot_owner *owner,
    struct arx_guardian_recovery_intent *intent)
{ return prepare(owner, intent, NULL); }

int arx_guardian_boot_prepare_enrolled(struct arx_guardian_boot_owner *owner,
    struct arx_guardian_recovery_intent *intent, unsigned char *administrator)
{
	if (administrator == NULL) {
		if (intent != NULL) memset(intent, 0, sizeof(*intent));
		return -1;
	}
	return prepare(owner, intent, administrator);
}
