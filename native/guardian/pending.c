/* SPDX-License-Identifier: BSD-3-Clause */
#include "records-private.h"
#include "store-platform.h"
#include <stddef.h>
#include <string.h>

static int nonzero(const unsigned char *bytes, size_t size)
{
	unsigned char value = 0;
	for (size_t i = 0; i < size; i++) value |= bytes[i];
	return value != 0;
}

static int profile(const unsigned char *bytes)
{
	int terminated = 0;
	for (size_t i = 0; i < 64; i++) {
		if (!bytes[i]) {
			if (!i) return 0;
			terminated = 1;
		} else if (terminated || !((bytes[i] >= 'a' && bytes[i] <= 'z') ||
		    (bytes[i] >= '0' && bytes[i] <= '9') || bytes[i] == '.' || bytes[i] == '-'))
			return 0;
	}
	return terminated;
}

int arx_guardian_record_decode(const unsigned char *bytes, int armed, struct arx_guardian_record *record)
{
	static const size_t fields[] = {8, 48, 80, 112, 144, 176, 208, 304, 336};
	int recovered = !armed && !memcmp(bytes, "ARXRF01\n", 8);
	if ((!recovered && memcmp(bytes, armed ? "ARXAR01\n" : "ARXCF01\n", 8)) || !profile(bytes + 240))
		return -1;
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
		if (!nonzero(bytes + fields[i], 32)) return -1;
	memset(record, 0, sizeof(*record));
	record->recovered = recovered;
	for (size_t i = 40; i < 48; i++) record->sequence = (record->sequence << 8) | bytes[i];
	memcpy(record->epoch, bytes + 8, 32);
	memcpy(record->job, bytes + 48, 32);
	memcpy(record->previous_commit, bytes + 80, 32);
	memcpy(record->previous_revision, bytes + 112, 32);
	memcpy(record->previous_bundle, bytes + 144, 32);
	memcpy(record->candidate_revision, bytes + 176, 32);
	memcpy(record->candidate_bundle, bytes + 208, 32);
	memcpy(record->profile, bytes + 240, 64);
	memcpy(record->request, bytes + 304, 32);
	memcpy(record->final_commit, bytes + 336, 32);
	if (armed && (!record->sequence || record->sequence == UINT64_MAX ||
	    !memcmp(record->previous_commit, record->final_commit, 32))) return -1;
	return 0;
}

int arx_guardian_record_initial(const struct arx_guardian_record *head)
{
	return head != NULL && !head->recovered && !head->sequence &&
	    !memcmp(head->previous_commit, head->final_commit, 32) &&
	    !memcmp(head->previous_revision, head->candidate_revision, 32) &&
	    !memcmp(head->previous_bundle, head->candidate_bundle, 32);
}

static int same(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode &&
	    a->size == b->size && a->links == b->links &&
	    a->mtime_seconds == b->mtime_seconds && a->mtime_nanoseconds == b->mtime_nanoseconds &&
	    a->ctime_seconds == b->ctime_seconds && a->ctime_nanoseconds == b->ctime_nanoseconds;
}

static int file_valid(const struct arx_guardian_store_metadata *info)
{
	return info->kind == ARX_GUARDIAN_STORE_REGULAR && !info->owner && !info->group &&
	    info->mode == 0600 && info->links == 1 && info->size == ARX_GUARDIAN_RECORD_BYTES;
}

static int refused(struct arx_guardian_watchdog *watchdog)
{ if (watchdog != NULL) watchdog->phase = ARX_GUARDIAN_UNSAFE; return -1; }

int arx_guardian_record_read(struct arx_guardian_pending *owner,
    enum arx_guardian_store_slot slot, struct arx_guardian_record *record, unsigned char *raw, struct arx_guardian_watchdog *watchdog)
{
	struct arx_guardian_store_metadata name, opened, after, final;
	unsigned char bytes[ARX_GUARDIAN_RECORD_BYTES];
	int valid;
	if (owner == NULL || record == NULL || owner->store < 3 || owner->unresolved_file != -1 ||
	    (slot != ARX_GUARDIAN_ARMED_RECORD && slot != ARX_GUARDIAN_AUTHORITY_RECORD)) return refused(watchdog);
	if (arx_guardian_store_name(owner->store, slot, &name) || !file_valid(&name)) return refused(watchdog);
	owner->unresolved_file = arx_guardian_store_open(owner->store, slot);
	if (owner->unresolved_file < 0) return refused(watchdog);
	valid = !arx_guardian_store_stat(owner->unresolved_file, &opened) && same(&name, &opened) &&
	    arx_guardian_store_bytes(owner->unresolved_file, bytes, sizeof(bytes)) == (ssize_t)sizeof(bytes) &&
	    !arx_guardian_store_stat(owner->unresolved_file, &after) && same(&opened, &after);
	/* A failed close retains identity even if the kernel might have closed it.
	 * Never retry close on a possibly reused number or admit another reader. */
	if (!valid) (void)refused(watchdog);
	if (arx_guardian_store_close(owner->unresolved_file)) return refused(watchdog);
	owner->unresolved_file = -1;
	if (!valid || arx_guardian_store_name(owner->store, slot, &final) || !same(&name, &final)) return refused(watchdog);
	if (arx_guardian_record_decode(bytes, slot == ARX_GUARDIAN_ARMED_RECORD, record)) return refused(watchdog);
	if (raw != NULL) memcpy(raw, bytes, sizeof(bytes));
	return 0;
}

static enum arx_guardian_recovery_choice resolve(const struct arx_guardian_record *armed,
    const struct arx_guardian_record *head)
{
	if (memcmp(armed->epoch, head->epoch, 32)) return ARX_GUARDIAN_RECOVERY_NONE;
	/* A recovered terminal head retains failed candidate/job/request identities,
	 * but selects PREVIOUS policy under a new commit. Never fall through to a
	 * confirmed/previous interpretation when this distinct tag mismatches. */
	if (head->recovered) {
		if (head->sequence == armed->sequence + 1 &&
		    !memcmp(head->job, armed->job, 32) &&
		    !memcmp(head->previous_commit, armed->previous_commit, 32) &&
		    !memcmp(head->previous_revision, armed->previous_revision, 32) &&
		    !memcmp(head->previous_bundle, armed->previous_bundle, 32) &&
		    !memcmp(head->candidate_revision, armed->candidate_revision, 32) &&
		    !memcmp(head->candidate_bundle, armed->candidate_bundle, 32) &&
		    !memcmp(head->profile, armed->profile, 64) &&
		    !memcmp(head->request, armed->request, 32) &&
		    memcmp(head->final_commit, armed->previous_commit, 32) &&
		    memcmp(head->final_commit, armed->final_commit, 32))
			return ARX_GUARDIAN_RECOVERY_RECOVERED;
		return ARX_GUARDIAN_RECOVERY_NONE;
	}
	if (head->sequence == armed->sequence - 1 && memcmp(head->job, armed->job, 32) &&
	    !memcmp(head->final_commit, armed->previous_commit, 32) &&
	    !memcmp(head->candidate_revision, armed->previous_revision, 32) &&
	    !memcmp(head->candidate_bundle, armed->previous_bundle, 32))
		return ARX_GUARDIAN_RECOVERY_PREVIOUS;
	if (head->sequence == armed->sequence + 1 &&
	    !memcmp(head->job, armed->job, 32) &&
	    !memcmp(head->previous_commit, armed->previous_commit, 32) &&
	    !memcmp(head->previous_revision, armed->previous_revision, 32) &&
	    !memcmp(head->previous_bundle, armed->previous_bundle, 32) &&
	    !memcmp(head->candidate_revision, armed->candidate_revision, 32) &&
	    !memcmp(head->candidate_bundle, armed->candidate_bundle, 32) &&
	    !memcmp(head->profile, armed->profile, 64) &&
	    !memcmp(head->request, armed->request, 32) &&
	    !memcmp(head->final_commit, armed->final_commit, 32))
		return ARX_GUARDIAN_RECOVERY_CANDIDATE;
	return ARX_GUARDIAN_RECOVERY_NONE;
}

enum arx_guardian_recovery_choice arx_guardian_records_pair(struct arx_guardian_pending *owner,
    struct arx_guardian_record *armed, struct arx_guardian_record *head,
    unsigned char *armed_raw, unsigned char *head_raw, struct arx_guardian_watchdog *watchdog)
{
	struct arx_guardian_store_metadata before, after;
	enum arx_guardian_recovery_choice choice;
	if (owner == NULL || armed == NULL || head == NULL || owner->store < 3 ||
	    owner->unresolved_file != -1 || owner->phase != ARX_GUARDIAN_PENDING_NEW)
		return ARX_GUARDIAN_RECOVERY_NONE;
	owner->phase = ARX_GUARDIAN_PENDING_UNSAFE;
	if (arx_guardian_store_stat(owner->store, &before) ||
	    before.kind != ARX_GUARDIAN_STORE_DIRECTORY || before.owner || before.group || before.mode != 0700 ||
	    arx_guardian_record_read(owner, ARX_GUARDIAN_ARMED_RECORD, armed, armed_raw, watchdog) ||
	    arx_guardian_record_read(owner, ARX_GUARDIAN_AUTHORITY_RECORD, head, head_raw, watchdog) ||
	    arx_guardian_store_stat(owner->store, &after) || !same(&before, &after)) {
		(void)refused(watchdog); return ARX_GUARDIAN_RECOVERY_NONE;
	}
	choice = resolve(armed, head);
	if (choice != ARX_GUARDIAN_RECOVERY_NONE) owner->phase = ARX_GUARDIAN_PENDING_SELECTED;
	else (void)refused(watchdog);
	return choice;
}

int arx_guardian_pending_read(struct arx_guardian_pending *owner,
    struct arx_guardian_recovery_intent *intent)
{
	struct arx_guardian_record armed, head;
	enum arx_guardian_recovery_choice choice;
	if (intent == NULL) return -1;
	memset(intent, 0, sizeof(*intent));
	choice = arx_guardian_records_pair(owner, &armed, &head, NULL, NULL, NULL);
	if (choice == ARX_GUARDIAN_RECOVERY_NONE) return -1;
	intent->choice = choice;
	intent->persisted_sequence = head.sequence;
	memcpy(intent->persisted_epoch, head.epoch, 32);
	memcpy(intent->journal_job, armed.job, 32);
	memcpy(intent->confirmed_commit, head.final_commit, 32);
	memcpy(intent->policy_revision, head.recovered ? head.previous_revision : head.candidate_revision, 32);
	memcpy(intent->bundle_digest, head.recovered ? head.previous_bundle : head.candidate_bundle, 32);
	memcpy(intent->compiler_profile, head.profile, 64);
	return 0;
}
