/* SPDX-License-Identifier: BSD-3-Clause */
#include "initial.h"
#include "admission.h"
#include "records-private.h"
#include <stdint.h>
#include <string.h>

static int identity(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode && a->links == b->links;
}
static int same(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return identity(a, b) && a->size == b->size &&
	    a->mtime_seconds == b->mtime_seconds && a->mtime_nanoseconds == b->mtime_nanoseconds &&
	    a->ctime_seconds == b->ctime_seconds && a->ctime_nanoseconds == b->ctime_nanoseconds;
}
static int times(const struct arx_guardian_store_metadata *info)
{
	return info->mtime_nanoseconds >= 0 && info->mtime_nanoseconds < 1000000000 &&
	    info->ctime_nanoseconds >= 0 && info->ctime_nanoseconds < 1000000000;
}
static int directory(const struct arx_guardian_store_metadata *info)
{
	return info->kind == ARX_GUARDIAN_STORE_DIRECTORY && !info->owner && !info->group &&
	    info->mode == 0700 && info->links && times(info);
}
static int file(const struct arx_guardian_store_metadata *info, size_t size, uint64_t device)
{
	return info->kind == ARX_GUARDIAN_STORE_REGULAR && !info->owner && !info->group &&
	    info->mode == 0600 && info->links == 1 && info->size == size &&
	    info->device == device && times(info);
}
static int fresh_owner(const struct arx_guardian_initial_owner *owner)
{
	int i;
	if (owner == NULL || owner->phase != ARX_GUARDIAN_INITIAL_NEW || owner->file != -1 ||
	    owner->close_attempted || owner->directory.phase != ARX_GUARDIAN_STORE_NEW) return 0;
	for (i = 0; i < 4; i++) if (owner->directory.descriptors[i] != -1) return 0;
	return 1;
}
static uint32_t length(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
size_t arx_guardian_initial_baseline_size(const unsigned char *header)
{
	static const uint32_t limits[] = {256U * 1024U, 64U * 1024U, 1024U * 1024U, 2048U * 1024U};
	size_t total = 24;
	if (header == NULL || memcmp(header, "ARXCB01\n", 8)) return 0;
	for (int i = 0; i < 4; i++) {
		uint32_t n = length(header + 8 + 4 * i);
		if (!n || n > limits[i]) return 0;
		total += n;
	}
	return total;
}
static int material(const unsigned char *record, const unsigned char *baseline, size_t count)
{
	static const char profile[64] = "openbsd-7.9-routed-static-publish-v1";
	struct arx_guardian_record head;
	unsigned char digest[32];
	if (record == NULL || baseline == NULL || count < 24 || count > ARX_GUARDIAN_BASELINE_MAX ||
	    arx_guardian_initial_baseline_size(baseline) != count || arx_guardian_record_decode(record, 0, &head) ||
	    !arx_guardian_record_initial(&head) || memcmp(head.profile, profile, 64)) return -1;
	if (arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,
	    baseline + 24, length(baseline + 8), digest) ||
	    memcmp(digest, head.candidate_revision, 32) ||
	    arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH, baseline, count, digest) ||
	    memcmp(digest, head.candidate_bundle, 32)) return -1;
	return 0;
}
static int place(struct arx_guardian_initial_owner *owner, enum arx_guardian_store_slot slot,
    const unsigned char *bytes, size_t count, uint64_t device, struct arx_guardian_store_metadata *written)
{
	struct arx_guardian_store_metadata empty, observed;
	unsigned char buffer[4096];
	size_t offset, chunk;
	owner->close_attempted = 0;
	owner->file = arx_guardian_initial_open(owner->directory.descriptors[3], slot);
	if (owner->file < 3 || arx_guardian_store_stat(owner->file, &empty) || !file(&empty, 0, device) ||
	    arx_guardian_initial_write(owner->file, bytes, count) != (ssize_t)count ||
	    arx_guardian_store_stat(owner->file, written) || !file(written, count, device) ||
	    !identity(&empty, written)) return -1;
	for (offset = 0; offset < count; offset += chunk) {
		chunk = count - offset;
		if (chunk > sizeof(buffer)) chunk = sizeof(buffer);
		if (arx_guardian_initial_read(owner->file, buffer, chunk, offset) != (ssize_t)chunk ||
		    memcmp(buffer, bytes + offset, chunk)) return -1;
	}
	if (arx_guardian_commit_file_sync(owner->file) || arx_guardian_store_stat(owner->file, &observed) ||
	    !same(written, &observed)) return -1;
	owner->close_attempted = 1;
	if (arx_guardian_store_close(owner->file)) return -1;
	owner->file = -1;
	if (arx_guardian_store_name(owner->directory.descriptors[3], slot, &observed) ||
	    !same(written, &observed) || arx_guardian_commit_directory_sync(owner->directory.descriptors[3])) return -1;
	return 0;
}

static int enrollment(const unsigned char *bytes, const unsigned char *record)
{
	unsigned char value = 0;
	if (bytes == NULL || memcmp(bytes, "ARXAV01\n", 8) ||
	    memcmp(bytes + 8, record + 8, 32) || memcmp(bytes + 40, record + 336, 32)) return -1;
	for (int i = 72; i < ARX_GUARDIAN_ADMIN_VERIFIER_BYTES; i++) value |= bytes[i];
	return value ? 0 : -1;
}
static int commission(struct arx_guardian_initial_owner *owner,
    const unsigned char *record, const unsigned char *verifier, const unsigned char *baseline, size_t count, int enrolled)
{
	struct arx_guardian_store_metadata before, after, saved_baseline, saved_record, saved_verifier, observed;
	int store, slot;
	/* No argument, boolean or successful namespace check can open this gate. */
	if (arx_guardian_commission_admission() || !fresh_owner(owner)) return -1;
	owner->phase = ARX_GUARDIAN_INITIAL_UNSAFE;
	if (material(record, baseline, count) || (enrolled && enrollment(verifier, record)) ||
	    arx_guardian_store_acquire(&owner->directory)) goto fail;
	store = owner->directory.descriptors[3];
	if (arx_guardian_store_stat(store, &before) || !directory(&before)) goto fail;
	for (slot = ARX_GUARDIAN_ARMED_RECORD; slot <= ARX_GUARDIAN_ADMINISTRATOR_VERIFIER; slot++)
		if (arx_guardian_initial_absent(store, (enum arx_guardian_store_slot)slot) != 1) goto fail;
	/* No record becomes eligible before the exact compiled baseline has completed
	 * file and namespace durability/readback. No overwrite or cleanup exists. */
	if (place(owner, ARX_GUARDIAN_INITIAL_BASELINE, baseline, count, before.device, &saved_baseline) ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_ARMED_RECORD) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) != 1 ||
	    (verifier != NULL && (place(owner, ARX_GUARDIAN_ADMINISTRATOR_VERIFIER, verifier,
	    ARX_GUARDIAN_ADMIN_VERIFIER_BYTES, before.device, &saved_verifier) ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_ARMED_RECORD) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) != 1)) ||
	    place(owner, ARX_GUARDIAN_AUTHORITY_RECORD, record, ARX_GUARDIAN_RECORD_BYTES, before.device, &saved_record) ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_ARMED_RECORD) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) != 1 ||
	    arx_guardian_store_name(store, ARX_GUARDIAN_INITIAL_BASELINE, &observed) || !same(&saved_baseline, &observed) ||
	    (verifier != NULL && (arx_guardian_store_name(store, ARX_GUARDIAN_ADMINISTRATOR_VERIFIER, &observed) ||
	    !same(&saved_verifier, &observed))) ||
	    (verifier == NULL && arx_guardian_initial_absent(store, ARX_GUARDIAN_ADMINISTRATOR_VERIFIER) != 1) ||
	    arx_guardian_store_name(store, ARX_GUARDIAN_AUTHORITY_RECORD, &observed) || !same(&saved_record, &observed) ||
	    arx_guardian_store_stat(store, &after) || !directory(&after) || !identity(&before, &after) ||
	    arx_guardian_store_release(&owner->directory)) goto fail;
	owner->phase = ARX_GUARDIAN_INITIAL_STORAGE_PREPARED;
	return 0;
fail:
	if (owner->file >= 0 && !owner->close_attempted) {
		owner->close_attempted = 1;
		if (!arx_guardian_store_close(owner->file)) owner->file = -1;
	}
	if (owner->directory.phase == ARX_GUARDIAN_STORE_OPEN)
		(void)arx_guardian_store_release(&owner->directory);
	return -1;
}

int arx_guardian_commission_initial(struct arx_guardian_initial_owner *owner,
    const unsigned char *record, const unsigned char *baseline, size_t count)
{ return commission(owner, record, NULL, baseline, count, 0); }

int arx_guardian_commission_enrolled(struct arx_guardian_initial_owner *owner,
    const unsigned char *record, const unsigned char *verifier, const unsigned char *baseline, size_t count)
{ return commission(owner, record, verifier, baseline, count, 1); }
