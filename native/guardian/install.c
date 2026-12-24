/* SPDX-License-Identifier: BSD-3-Clause */
#include "install.h"
#ifdef ARX_RUNTIME_SEALED
#include "network.h"
#endif
#include "initial.h"
#include "admission.h"
#include "records-private.h"
#include "compiler.h"
#include "watchdog.h"
#include "lan-platform.h"
#include "preapply.h"
#include "verifier-job.h"
#include "platform.h"
#include "run.h"
#include <stdlib.h>
#include <string.h>

static int retained_current(struct arx_guardian_install_owner *);
static int retained_release(struct arx_guardian_install_owner *);
static int material_frame(const struct arx_guardian_v2_material *, unsigned char **, size_t *);
static struct arx_guardian_install_owner *current_map(struct arx_guardian_install_owner *);
static int prepared_context(const struct arx_guardian_prepared_job *);
static int plan_resources_retired(struct arx_guardian_install_owner *);
/* One actual bootstrap lifetime in this fixed process. Parsed selectors, copied
 * install structs and arbitrary store pointers cannot register another owner. */
static struct arx_guardian_install_owner *actual_boot_owner;

static int same(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode &&
	    a->links == b->links && a->size == b->size &&
	    a->mtime_seconds == b->mtime_seconds && a->mtime_nanoseconds == b->mtime_nanoseconds &&
	    a->ctime_seconds == b->ctime_seconds && a->ctime_nanoseconds == b->ctime_nanoseconds;
}
static int regular(const struct arx_guardian_store_metadata *p, size_t size, uint64_t device)
{
	return p->kind == ARX_GUARDIAN_STORE_REGULAR && !p->owner && !p->group &&
	    p->mode == 0600 && p->links == 1 && p->size == size && p->device == device &&
	    p->mtime_nanoseconds >= 0 && p->mtime_nanoseconds < 1000000000 &&
	    p->ctime_nanoseconds >= 0 && p->ctime_nanoseconds < 1000000000;
}
static uint32_t length(const unsigned char *p)
{ return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static int close_file(struct arx_guardian_install_owner *o, enum arx_guardian_install_fd slot)
{
	if (o->fd[slot] < 0) return 0;
	if (o->close_attempted & (1U << slot)) return -1;
	o->close_attempted |= 1U << slot;
	if (arx_guardian_store_close(o->fd[slot])) return -1;
	o->fd[slot] = -1;
	return 0;
}
static int fresh(struct arx_guardian_install_owner *o)
{
	if (o == NULL || o->phase != ARX_GUARDIAN_INSTALL_NEW || o->child || o->birth_uncertain || o->reaped ||
	    o->prepare_attempted || o->prepared != NULL || o->activation != NULL ||
	    o->selected_map != NULL || o->completed != NULL ||
	    o->v2 != NULL || o->v2_boot != NULL || o->material != NULL || o->plan != NULL ||
	    o->boot_entropy_calls || o->boot_entropy_limit || o->boot_map_ready || o->boot_complete ||
	    o->close_attempted || o->ticket_open || o->ticket_end_attempted ||
	    o->directory.phase != ARX_GUARDIAN_STORE_NEW || o->authority.store != -1 ||
	    o->authority.unresolved_file != -1 || o->authority.phase != ARX_GUARDIAN_PENDING_NEW) return 0;
	for (int i = 0; i < ARX_INSTALL_FDS; i++) if (o->fd[i] != -1) return 0;
	for (int i = 0; i < 4; i++) if (o->directory.descriptors[i] != -1) return 0;
	return 1;
}
/* Parse labels ONLY from the exact trusted fixed compiler's PF emission. This
 * is not a PF parser or a source of installed authority. Every emitted rule has
 * one final bounded compiler label; full native operation still must qualify. */
static int labels(struct arx_guardian_install_owner *o, const unsigned char *pf, size_t size)
{
	size_t start = 0, end, label;
	uint32_t count = 0;
	while (start < size) {
		for (end = start; end < size && pf[end] != '\n'; end++) if (!pf[end]) return -1;
		if (end == size) return -1;
		if ((end - start >= 6 && !memcmp(pf + start, "block ", 6)) ||
		    (end - start >= 5 && !memcmp(pf + start, "pass ", 5)) ||
		    (end - start >= 6 && !memcmp(pf + start, "match ", 6))) {
			if (count == ARX_GUARDIAN_INSTALL_RULES_MAX || pf[end - 1] != '"') return -1;
			label = end - 1;
			while (label > start && pf[label - 1] != '"') label--;
			if (label < start + 8 || memcmp(pf + label - 8, " label \"", 8) ||
			    end - 1 - label == 0 || end - 1 - label >= ARX_GUARDIAN_INSTALL_LABEL_BYTES) return -1;
			memset(o->labels[count], 0, ARX_GUARDIAN_INSTALL_LABEL_BYTES);
			for (size_t i = label; i < end - 1; i++) {
				if (!((pf[i] >= 'a' && pf[i] <= 'z') || (pf[i] >= 'A' && pf[i] <= 'Z') ||
				    (pf[i] >= '0' && pf[i] <= '9') || pf[i] == '_')) return -1;
				o->labels[count][i - label] = pf[i];
			}
			count++;
		} else if (end == start || (pf[start] != '#' &&
		    !(end - start >= 4 && !memcmp(pf + start, "set ", 4)) &&
		    !(end - start >= 7 && !memcmp(pf + start, "table <", 7)))) return -1;
		start = end + 1;
	}
	o->count = count;
	return count ? 0 : -1;
}
/* Read an immutable protected bundle as DATA. Its full identities must agree
 * with the actual protected records, but this does not issue compiler custody. */
static int baseline_frame(struct arx_guardian_install_owner *o,
    enum arx_guardian_store_slot slot, enum arx_guardian_install_fd fdslot,
    const unsigned char *revision, const unsigned char *bundle,
    unsigned char **bytes, size_t *size)
{
	struct arx_guardian_store_metadata directory, name, opened, after, final;
	unsigned char header[24], digest[32], *frame;
	size_t n, at, chunk;
	int store = o->directory.descriptors[3];
	if (arx_guardian_store_stat(store, &directory) ||
	    arx_guardian_store_name(store, slot, &name) ||
	    name.size < sizeof(header) || name.size > ARX_GUARDIAN_BASELINE_MAX ||
	    !regular(&name, (size_t)name.size, directory.device)) return -1;
	o->fd[fdslot] = arx_guardian_store_open(store, slot);
	if (o->fd[fdslot] < 3 || arx_guardian_store_stat(o->fd[fdslot], &opened) || !same(&name, &opened) ||
	    arx_guardian_initial_read(o->fd[fdslot], header, sizeof(header), 0) != sizeof(header) ||
	    !(n = arx_guardian_initial_baseline_size(header)) || n != name.size) return -1;
	frame = malloc(n);
	if (frame == NULL) return -1;
	for (at = 0; at < n; at += chunk) {
		chunk = n - at; if (chunk > 4096) chunk = 4096;
		if (arx_guardian_initial_read(o->fd[fdslot], frame + at, chunk, at) != (ssize_t)chunk) goto fail;
	}
	if (memcmp(frame, header, sizeof(header)) || arx_guardian_initial_baseline_size(frame) != n ||
	    arx_guardian_store_stat(o->fd[fdslot], &after) || !same(&opened, &after) || close_file(o, fdslot) ||
	    arx_guardian_store_name(store, slot, &final) || !same(&name, &final) ||
	    arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH, frame + 24, length(frame + 8), digest) ||
	    memcmp(digest, revision, 32) ||
	    arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH, frame, n, digest) ||
	    memcmp(digest, bundle, 32)) goto fail;
	*bytes = frame; *size = n; return 0;
fail:
	free(frame); return -1;
}
static int record_names(struct arx_guardian_install_owner *o)
{
	struct arx_guardian_store_metadata directory, name;
	int store = o->directory.descriptors[3];
	if (arx_guardian_store_stat(store, &directory) ||
	    arx_guardian_store_name(store, ARX_GUARDIAN_AUTHORITY_RECORD, &name) ||
	    !regular(&name, ARX_GUARDIAN_RECORD_BYTES, directory.device)) return -1;
	if (o->selected.choice == ARX_GUARDIAN_RECOVERY_INITIAL)
		return arx_guardian_store_armed_missing(store) == 1 ? 0 : -1;
	return arx_guardian_store_name(store, ARX_GUARDIAN_ARMED_RECORD, &name) ||
	    !regular(&name, ARX_GUARDIAN_RECORD_BYTES, directory.device) ? -1 : 0;
}
static int baseline(struct arx_guardian_install_owner *o, unsigned char **bytes, size_t *size)
{
	struct arx_guardian_record head, armed;
	static const char profile[64] = "openbsd-7.9-routed-static-publish-v1";
	enum arx_guardian_recovery_choice choice = o->selected.choice;
	unsigned char *root = NULL;
	size_t root_size;
	if (record_names(o)) return -1;
	if (choice == ARX_GUARDIAN_RECOVERY_INITIAL) {
		if (arx_guardian_record_read(&o->authority, ARX_GUARDIAN_AUTHORITY_RECORD, &head,
		    o->authority_bytes, NULL) || !arx_guardian_record_initial(&head) ||
		    memcmp(head.final_commit, o->administrator + 40, 32)) return -1;
	} else {
		if (arx_guardian_records_pair(&o->authority, &armed, &head, o->armed_bytes,
		    o->authority_bytes, NULL) != choice || armed.sequence != 1 ||
		    memcmp(armed.previous_commit, o->administrator + 40, 32) ||
		    memcmp(armed.profile, profile, sizeof(profile)) ||
		    memcmp(armed.job, o->selected.journal_job, 32) ||
		    (choice == ARX_GUARDIAN_RECOVERY_PREVIOUS && !arx_guardian_record_initial(&head))) return -1;
	}
	if (record_names(o) || memcmp(head.profile, profile, sizeof(profile)) ||
	    memcmp(head.epoch, o->selected.persisted_epoch, 32) || head.sequence != o->selected.persisted_sequence ||
	    memcmp(head.final_commit, o->selected.confirmed_commit, 32) ||
	    memcmp(head.recovered ? head.previous_revision : head.candidate_revision, o->selected.policy_revision, 32) ||
	    memcmp(head.recovered ? head.previous_bundle : head.candidate_bundle, o->selected.bundle_digest, 32)) return -1;
	/* On the first pending job, independently read the original root bundle as
	 * well as the selected candidate. The enrollment root is not reconstructed
	 * from an arbitrary new journal or copied current-record bytes. */
	if (baseline_frame(o, ARX_GUARDIAN_INITIAL_BASELINE, ARX_INSTALL_ROOT_BASELINE,
	    choice == ARX_GUARDIAN_RECOVERY_INITIAL ? head.candidate_revision : armed.previous_revision,
	    choice == ARX_GUARDIAN_RECOVERY_INITIAL ? head.candidate_bundle : armed.previous_bundle,
	    &root, &root_size)) return -1;
	o->stage_slot = ARX_GUARDIAN_INITIAL_INSTALL_PF;
	if (choice != ARX_GUARDIAN_RECOVERY_CANDIDATE) {
		*bytes = root; *size = root_size; return 0;
	}
	free(root);
	o->stage_slot = ARX_GUARDIAN_CANDIDATE_INSTALL_PF;
	return baseline_frame(o, ARX_GUARDIAN_CANDIDATE_BASELINE, ARX_INSTALL_BASELINE,
	    head.candidate_revision, head.candidate_bundle, bytes, size);
}
static int stage_file_current(struct arx_guardian_install_owner *o)
{
	struct arx_guardian_store_metadata observed;
	if (o->material != NULL) return arx_guardian_v2_material_current(o->material);
	return arx_guardian_store_stat(o->fd[ARX_INSTALL_INPUT], &observed) || !same(&o->staged, &observed) ||
	    arx_guardian_store_name(o->directory.descriptors[3], o->stage_slot, &observed) ||
	    !same(&o->staged, &observed) ? -1 : 0;
}
static int stage_current(struct arx_guardian_install_owner *o)
{
	struct arx_guardian_store_metadata observed;
	if (o->material != NULL) return arx_guardian_v2_material_current(o->material);
	return stage_file_current(o) || arx_guardian_store_stat(o->directory.descriptors[3], &observed) ||
	    !same(&o->staged_directory, &observed) ? -1 : 0;
}
static int authority_current(struct arx_guardian_install_owner *o)
{
	struct arx_guardian_record record;
	unsigned char bytes[ARX_GUARDIAN_RECORD_BYTES];
	if (o->v2 != NULL) {
		struct arx_guardian_v2_selection s;
		const unsigned char *head;
		if (arx_guardian_v2_selected(o->v2, &s) ||
		    memcmp(s.selector, o->v2_selection.selector, sizeof(s.selector))) return -1;
		head = s.manifest + (s.kind == 'P' ? 912 : 544);
		return memcmp(head, o->authority_bytes, sizeof(o->authority_bytes)) ||
		    (s.kind == 'P' && memcmp(s.manifest + 544, o->armed_bytes, sizeof(o->armed_bytes))) ? -1 : 0;
	}
	if (record_names(o) ||
	    arx_guardian_record_read(&o->authority, ARX_GUARDIAN_AUTHORITY_RECORD, &record, bytes, NULL) ||
	    memcmp(bytes, o->authority_bytes, sizeof(bytes))) return -1;
	if (o->selected.choice != ARX_GUARDIAN_RECOVERY_INITIAL &&
	    (arx_guardian_record_read(&o->authority, ARX_GUARDIAN_ARMED_RECORD, &record, bytes, NULL) ||
	    memcmp(bytes, o->armed_bytes, sizeof(bytes)))) return -1;
	return record_names(o);
}
static int stage(struct arx_guardian_install_owner *o, const unsigned char *pf, size_t size, int create)
{
	struct arx_guardian_store_metadata directory, empty, written, observed;
	unsigned char buffer[4096];
	size_t at, chunk;
	int missing, store = o->directory.descriptors[3];
	if (!size || size > 1024U * 1024U || arx_guardian_store_stat(store, &directory) ||
	    (missing = arx_guardian_initial_absent(store, o->stage_slot)) < 0) return -1;
	if (missing == 1) {
		if (!create) return -1;
		o->fd[ARX_INSTALL_STAGE] = arx_guardian_install_stage(store, o->stage_slot);
		if (o->fd[ARX_INSTALL_STAGE] < 3 || arx_guardian_store_stat(o->fd[ARX_INSTALL_STAGE], &empty) ||
		    !regular(&empty, 0, directory.device) ||
		    arx_guardian_initial_write(o->fd[ARX_INSTALL_STAGE], pf, size) != (ssize_t)size ||
		    arx_guardian_store_stat(o->fd[ARX_INSTALL_STAGE], &written) || !regular(&written, size, directory.device) ||
		    written.inode != empty.inode) return -1;
		for (at = 0; at < size; at += chunk) {
			chunk = size - at; if (chunk > sizeof(buffer)) chunk = sizeof(buffer);
			if (arx_guardian_initial_read(o->fd[ARX_INSTALL_STAGE], buffer, chunk, at) != (ssize_t)chunk ||
			    memcmp(buffer, pf + at, chunk)) return -1;
		}
		if (arx_guardian_commit_file_sync(o->fd[ARX_INSTALL_STAGE]) ||
		    arx_guardian_store_stat(o->fd[ARX_INSTALL_STAGE], &observed) || !same(&written, &observed) ||
		    close_file(o, ARX_INSTALL_STAGE) ||
		    arx_guardian_store_name(store, o->stage_slot, &observed) || !same(&written, &observed) ||
		    arx_guardian_commit_directory_sync(store)) return -1;
	} else if (arx_guardian_store_name(store, o->stage_slot, &written) ||
	    !regular(&written, size, directory.device)) return -1;
	/* Clean same-appliance boot may reuse exact protected DATA under the
	 * separately qualified current boot/reset and sole-writer lifetime. Presence
	 * never proves that premise; no partial/foreign/stale overwrite is allowed. */
	o->fd[ARX_INSTALL_INPUT] = arx_guardian_store_open(store, o->stage_slot);
	if (o->fd[ARX_INSTALL_INPUT] < 3 || arx_guardian_store_stat(o->fd[ARX_INSTALL_INPUT], &observed) ||
	    !same(&written, &observed)) return -1;
	for (at = 0; at < size; at += chunk) {
		chunk = size - at; if (chunk > sizeof(buffer)) chunk = sizeof(buffer);
		if (arx_guardian_initial_read(o->fd[ARX_INSTALL_INPUT], buffer, chunk, at) != (ssize_t)chunk ||
		    memcmp(buffer, pf + at, chunk)) return -1;
	}
	if (arx_guardian_commit_file_sync(o->fd[ARX_INSTALL_INPUT]) ||
	    arx_guardian_store_stat(o->fd[ARX_INSTALL_INPUT], &observed) || !same(&written, &observed) ||
	    arx_guardian_store_name(store, o->stage_slot, &observed) || !same(&written, &observed) ||
	    arx_guardian_commit_directory_sync(store) || arx_guardian_store_stat(store, &o->staged_directory)) return -1;
	o->staged = written;
	/* No writable handle exists at birth; stdin is the complete read-only regular
	 * file, never a pipe that can turn a truncated valid prefix into a load. */
	return stage_current(o);
}
static int finish(struct arx_guardian_install_owner *o)
{
	uint64_t now, previous, deadline;
	int result, action = 0;
	if (arx_guardian_install_clock(&previous) || previous > UINT64_MAX - 10000) return -1;
	deadline = previous + 10000;
	for (;;) {
		result = arx_guardian_install_wait(o->child, &o->status);
		if (result == 1) { o->reaped = 1; return o->status ? -1 : 0; }
		if (result != 0 || arx_guardian_install_clock(&now) || now < previous) return -1;
		previous = now;
		if (now >= deadline) {
			if (action == 2 || now > UINT64_MAX - 1000 ||
			    arx_guardian_install_signal(o->child, ++action)) return -1;
			deadline = now + 1000;
		}
		if (arx_guardian_install_pause()) return -1;
	}
}
static int readback(struct arx_guardian_install_owner *o)
{
	uint32_t count, number;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	o->fd[ARX_INSTALL_PF] = arx_guardian_install_pf();
	if (o->fd[ARX_INSTALL_PF] < 3 || arx_guardian_install_running(o->fd[ARX_INSTALL_PF]) ||
	    arx_guardian_install_states(o->fd[ARX_INSTALL_PF]) || arx_guardian_install_noanchors(o->fd[ARX_INSTALL_PF])) return -1;
	if (arx_guardian_install_rules(o->fd[ARX_INSTALL_PF], &o->ticket, &count)) return -1;
	o->ticket_open = 1;
	if (count != o->count) return -1;
	for (uint32_t i = 0; i < count; i++) {
		memset(label, 0, sizeof(label));
		if (arx_guardian_install_rule(o->fd[ARX_INSTALL_PF], o->ticket, i, &number, label) != 1 ||
		    number != i || memcmp(label, o->labels[i], sizeof(label))) return -1;
	}
	return arx_guardian_install_rule(o->fd[ARX_INSTALL_PF], o->ticket, count, &number, label) == 0 &&
	    !arx_guardian_install_noanchors(o->fd[ARX_INSTALL_PF]) &&
	    !arx_guardian_install_running(o->fd[ARX_INSTALL_PF]) ? 0 : -1;
}
int arx_guardian_install_release(struct arx_guardian_install_owner *o)
{
	int failed = 0;
	if (o == NULL || o->phase == ARX_GUARDIAN_INSTALL_NEW ||
	    o->phase == ARX_GUARDIAN_INSTALL_CLOSED || o->activation != NULL ||
	    o->birth_uncertain || (o->child > 0 && !o->reaped) || plan_resources_retired(o)) return -1;
	o->phase = ARX_GUARDIAN_INSTALL_UNSAFE;
	if (o->selected_map != NULL && retained_release(o)) return -1;
	o->count = 0; memset(o->labels, 0, sizeof(o->labels));
	if (o->ticket_open && !o->ticket_end_attempted) {
		o->ticket_end_attempted = 1;
		if (arx_guardian_install_end(o->fd[ARX_INSTALL_PF], o->ticket)) failed = 1;
		else o->ticket_open = 0;
	} else if (o->ticket_open) failed = 1;
	for (int i = 0; i < ARX_INSTALL_FDS; i++) if (close_file(o, (enum arx_guardian_install_fd)i)) failed = 1;
	if (!failed) o->material_borrow_retired = 1;
	if (o->v2 != NULL && (!failed && arx_guardian_v2_store_release(o->v2, o))) failed = 1;
	/* A V2 store/material close failure retains the original directory owner. */
	if (o->v2 != NULL && failed) return -1;
	if (o->directory.phase == ARX_GUARDIAN_STORE_OPEN) {
		if (arx_guardian_store_release(&o->directory)) failed = 1;
		else o->authority.store = -1;
	} else for (int i = 0; i < 4; i++) if (o->directory.descriptors[i] >= 0) failed = 1;
	if (o->authority.unresolved_file >= 0) failed = 1;
	if (o->boot.pending.unresolved_file >= 0) failed = 1;
	for (int i = 0; i < 4; i++) if (o->boot.directory.descriptors[i] >= 0) failed = 1;
	if (!failed) o->phase = ARX_GUARDIAN_INSTALL_CLOSED;
	return failed ? -1 : 0;
}
static int install_boot(struct arx_guardian_install_owner *o, int initial_only)
{
	unsigned char *frame = NULL;
	size_t size, offset, pf_size;
	int store;
	if (arx_guardian_installed_admission() || !fresh(o)) return -1;
	o->phase = ARX_GUARDIAN_INSTALL_UNSAFE;
	if (arx_guardian_boot_prepare_enrolled(&o->boot, &o->selected, o->administrator) ||
	    (initial_only && o->selected.choice != ARX_GUARDIAN_RECOVERY_INITIAL) ||
	    arx_guardian_store_acquire(&o->directory)) goto fail;
	store = o->directory.descriptors[3]; o->authority.store = store;
	if (baseline(o, &frame, &size)) goto fail;
	offset = 24 + (size_t)length(frame + 8) + length(frame + 12); pf_size = length(frame + 16);
	if (offset > size || pf_size > size - offset || labels(o, frame + offset, pf_size) ||
	    stage(o, frame + offset, pf_size, 1)) goto fail;
	free(frame); frame = NULL;
	o->fd[ARX_INSTALL_PROGRAM] = arx_guardian_install_program();
	if (o->fd[ARX_INSTALL_PROGRAM] < 3 || arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) ||
	    authority_current(o)) goto fail;
	/* Birth is the sole source of child identity. This fixed root-trusted leaf
	 * has no pledge/no-descendant enforcement claim. Linked-image and exclusive-
	 * writer/target/compiler qualification are still required by closed admission. */
	o->child = arx_guardian_install_birth(o->fd[ARX_INSTALL_INPUT], o->fd[ARX_INSTALL_PROGRAM]);
	if (o->child == 0) { o->birth_uncertain = 1; goto fail; }
	if (o->child <= 0 || finish(o) || arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) ||
	    stage_current(o) || authority_current(o) || readback(o)) goto fail;
	o->phase = ARX_GUARDIAN_INSTALL_MAPPED;
	return 0;
fail:
	free(frame);
	o->count = 0; memset(o->labels, 0, sizeof(o->labels));
	(void)arx_guardian_install_release(o);
	return -1;
}
int arx_guardian_install_initial(struct arx_guardian_install_owner *o)
{ return install_boot(o, 1); }
int arx_guardian_install_boot(struct arx_guardian_install_owner *o)
{ return install_boot(o, 0); }
int arx_guardian_install_current(struct arx_guardian_install_owner *o)
{
	uint32_t number;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	if (arx_guardian_installed_admission() || o == NULL || (o->phase != ARX_GUARDIAN_INSTALL_MAPPED && o->phase != ARX_GUARDIAN_INSTALL_PREPARED)) return -1;
	if (o->selected_map != NULL) return retained_current(o);
	if (!o->reaped || o->status || !o->ticket_open || o->ticket_end_attempted) return -1;
	if (arx_guardian_install_rule(o->fd[ARX_INSTALL_PF], o->ticket, o->count, &number, label) == 0 &&
	    !arx_guardian_install_running(o->fd[ARX_INSTALL_PF]) &&
	    !arx_guardian_install_noanchors(o->fd[ARX_INSTALL_PF]) &&
	    !arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) && !stage_current(o) &&
	    !authority_current(o)) return 0;
	o->phase = ARX_GUARDIAN_INSTALL_UNSAFE;
	o->count = 0; memset(o->labels, 0, sizeof(o->labels));
	return -1;
}

/* This object has no public definition/constructor and is issued only after the
 * actual same-owner compiler-copy + candidate/armed durability path below. */
struct arx_guardian_prepared_job {
	struct arx_guardian_install_owner *owner;
	struct arx_guardian_store_metadata candidate;
	unsigned char armed[ARX_GUARDIAN_RECORD_BYTES];
	int ready;
	const struct arx_guardian_apply_plan *plan;
	struct arx_guardian_verifier_job *verifier_job;
	const struct arx_guardian_v2_pending *pending;
};
static int identity(const struct arx_guardian_store_metadata *a,
    const struct arx_guardian_store_metadata *b)
{
	return a->kind == b->kind && a->owner == b->owner && a->group == b->group &&
	    a->mode == b->mode && a->device == b->device && a->inode == b->inode && a->links == b->links;
}
static int data_id(const unsigned char *id)
{
	unsigned char any = 0;
	if (id == NULL) return 0;
	for (int i = 0; i < 32; i++) any |= id[i];
	return any != 0;
}
static int job_ids(struct arx_guardian_install_owner *o, const unsigned char *job,
    const unsigned char *request, const unsigned char *commit)
{
	const unsigned char *ids[] = {job, request, commit};
	static const size_t old[] = {8, 48, 304, 336};
	for (int i = 0; i < 3; i++) {
		if (!data_id(ids[i])) return -1;
		for (int j = 0; j < i; j++) if (!memcmp(ids[i], ids[j], 32)) return -1;
		for (size_t j = 0; j < sizeof(old) / sizeof(old[0]); j++)
			if (!memcmp(ids[i], o->authority_bytes + old[j], 32)) return -1;
	}
	return 0;
}
static int place_job(struct arx_guardian_install_owner *o, enum arx_guardian_store_slot slot,
    enum arx_guardian_install_fd fdslot, const unsigned char *bytes, size_t size,
    struct arx_guardian_store_metadata *written)
{
	struct arx_guardian_store_metadata empty, observed;
	unsigned char buffer[4096];
	size_t at, chunk;
	int store = o->directory.descriptors[3];
	o->fd[fdslot] = arx_guardian_initial_open(store, slot);
	if (o->fd[fdslot] < 3 || arx_guardian_store_stat(o->fd[fdslot], &empty) ||
	    !regular(&empty, 0, o->staged_directory.device) ||
	    arx_guardian_initial_write(o->fd[fdslot], bytes, size) != (ssize_t)size ||
	    arx_guardian_store_stat(o->fd[fdslot], written) || !regular(written, size, o->staged_directory.device) ||
	    !identity(&empty, written)) return -1;
	for (at = 0; at < size; at += chunk) {
		chunk = size - at; if (chunk > sizeof(buffer)) chunk = sizeof(buffer);
		if (arx_guardian_initial_read(o->fd[fdslot], buffer, chunk, at) != (ssize_t)chunk ||
		    memcmp(buffer, bytes + at, chunk)) return -1;
	}
	if (arx_guardian_commit_file_sync(o->fd[fdslot]) ||
	    arx_guardian_store_stat(o->fd[fdslot], &observed) || !same(written, &observed) || close_file(o, fdslot) ||
	    arx_guardian_store_name(store, slot, &observed) || !same(written, &observed) ||
	    arx_guardian_commit_directory_sync(store)) return -1;
	return 0;
}
/* Advance only the timestamp expectation of THIS live owner after one exact
 * known append+readback+file/directory sync. No blind refresh after a failed or
 * unknown mutation, no new owner, and no sole-writer proof from a directory. */
static int appended(struct arx_guardian_install_owner *o, enum arx_guardian_store_slot slot,
    const struct arx_guardian_store_metadata *written)
{
	struct arx_guardian_store_metadata directory, final, named;
	uint32_t number;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	int store = o->directory.descriptors[3];
	if (arx_guardian_store_stat(store, &directory) || !identity(&o->staged_directory, &directory) ||
	    directory.mtime_nanoseconds < 0 || directory.mtime_nanoseconds >= 1000000000 ||
	    directory.ctime_nanoseconds < 0 || directory.ctime_nanoseconds >= 1000000000 ||
	    arx_guardian_store_name(store, slot, &named) || !same(written, &named) ||
	    stage_file_current(o) || authority_current(o) ||
	    arx_guardian_install_rule(o->fd[ARX_INSTALL_PF], o->ticket, o->count, &number, label) != 0 ||
	    arx_guardian_install_running(o->fd[ARX_INSTALL_PF]) ||
	    arx_guardian_install_noanchors(o->fd[ARX_INSTALL_PF]) ||
	    arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) ||
	    arx_guardian_store_stat(store, &final) || !same(&directory, &final)) return -1;
	o->staged_directory = directory;
	return arx_guardian_install_current(o);
}
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_job(
    struct arx_guardian_install_owner *o, const unsigned char *job,
    const unsigned char *request, const unsigned char *commit)
{
	struct arx_guardian_prepared_job *prepared;
	struct arx_guardian_store_metadata armed_metadata;
	struct arx_guardian_store_metadata observed;
	struct arx_guardian_record a, head;
	unsigned char digest[32], armed_read[368], head_read[368];
	const unsigned char *output;
	size_t size = 0;
	int store;
	if (arx_guardian_installed_admission() || o == NULL ||
	    o->phase != ARX_GUARDIAN_INSTALL_MAPPED || o->prepare_attempted || o->prepared != NULL ||
	    o->selected.choice != ARX_GUARDIAN_RECOVERY_INITIAL) return NULL;
	/* One actual attempt, including failed input/compiler/durability checks. No
	 * reset/replacement attempt is inferred from unchanged current policy. */
	o->prepare_attempted = 1;
	if (arx_guardian_install_current(o) || job_ids(o, job, request, commit) ||
	    arx_guardian_compiler_current() || (output = arx_guardian_compiler_output(&size)) == NULL ||
	    size < 24 || size > ARX_GUARDIAN_BASELINE_MAX || arx_guardian_initial_baseline_size(output) != size)
		goto fail;
	prepared = calloc(1, sizeof(*prepared));
	if (prepared == NULL) goto fail;
	o->prepared = prepared; prepared->owner = o;
	memcpy(prepared->armed, o->authority_bytes, sizeof(prepared->armed));
	memcpy(prepared->armed, "ARXAR01\n", 8); prepared->armed[47] = 1;
	memcpy(prepared->armed + 48, job, 32); memcpy(prepared->armed + 304, request, 32);
	memcpy(prepared->armed + 336, commit, 32);
	if (arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH, output + 24, length(output + 8), digest)) goto fail;
	memcpy(prepared->armed + 176, digest, 32);
	if (arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH, output, size, digest)) goto fail;
	memcpy(prepared->armed + 208, digest, 32);
	/* Equal policy alone is insufficient: declared facts/native output may differ.
	 * Exact full bundle plus policy equality is a no-op, not a new armed job. */
	if (!memcmp(prepared->armed + 176, o->authority_bytes + 176, 64)) goto fail;
	store = o->directory.descriptors[3];
	if (arx_guardian_initial_absent(store, ARX_GUARDIAN_ARMED_RECORD) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_CANDIDATE_BASELINE) != 1 ||
	    arx_guardian_initial_absent(store, ARX_GUARDIAN_CANDIDATE_INSTALL_PF) != 1 ||
	    arx_guardian_install_current(o) ||
	    place_job(o, ARX_GUARDIAN_CANDIDATE_BASELINE, ARX_INSTALL_CANDIDATE_WRITE, output, size, &prepared->candidate) ||
	    arx_guardian_compiler_current() || appended(o, ARX_GUARDIAN_CANDIDATE_BASELINE, &prepared->candidate) ||
	    arx_guardian_compiler_release() || arx_guardian_install_current(o) ||
	    place_job(o, ARX_GUARDIAN_ARMED_RECORD, ARX_INSTALL_ARMED_WRITE,
	    prepared->armed, sizeof(prepared->armed), &armed_metadata)) goto fail;
	/* Only the actual just-written exact pair changes THIS owner's expected
	 * journal state. It still maps PREVIOUS, never the uninstalled candidate. */
	if (arx_guardian_records_pair(&o->authority, &a, &head, armed_read, head_read, NULL) != ARX_GUARDIAN_RECOVERY_PREVIOUS ||
	    memcmp(armed_read, prepared->armed, sizeof(armed_read)) ||
	    memcmp(head_read, o->authority_bytes, sizeof(head_read))) goto fail;
	memcpy(o->armed_bytes, armed_read, sizeof(armed_read));
	o->selected.choice = ARX_GUARDIAN_RECOVERY_PREVIOUS;
	memcpy(o->selected.journal_job, job, 32);
	if (appended(o, ARX_GUARDIAN_ARMED_RECORD, &armed_metadata) ||
	    arx_guardian_store_name(store, ARX_GUARDIAN_CANDIDATE_BASELINE, &observed) ||
	    !same(&prepared->candidate, &observed)) goto fail;
	o->phase = ARX_GUARDIAN_INSTALL_PREPARED; prepared->ready = 1;
	return prepared;
fail:
	o->phase = ARX_GUARDIAN_INSTALL_UNSAFE;
	o->count = 0; memset(o->labels, 0, sizeof(o->labels));
	/* No arming/rollback/cleanup guess. Preserve old ticket/store/program and any
	 * failed close; known new writable handles get at most one close attempt. */
	(void)close_file(o, ARX_INSTALL_CANDIDATE_WRITE);
	(void)close_file(o, ARX_INSTALL_ARMED_WRITE);
	return NULL;
}
int arx_guardian_install_preparation_current(const struct arx_guardian_prepared_job *p)
{
	struct arx_guardian_store_metadata observed;
	struct arx_guardian_install_owner *o;
	if (arx_guardian_installed_admission() || p == NULL || !p->ready || (o = p->owner) == NULL ||
	    o->prepared != p || o->phase != ARX_GUARDIAN_INSTALL_PREPARED) return -1;
	if (p->pending != NULL) {
		struct arx_guardian_v2_selection s;
		if (o->v2 != NULL && !arx_guardian_v2_pending_selected(p->pending, &s) &&
		    !memcmp(s.selector, o->v2_selection.selector, sizeof(s.selector)) &&
		    !memcmp(s.manifest + 544, p->armed, sizeof(p->armed)) &&
		    arx_guardian_v2_pending_material(p->pending, ARX_GUARDIAN_V2_PREVIOUS) != NULL &&
		    arx_guardian_v2_pending_material(p->pending, ARX_GUARDIAN_V2_CANDIDATE) != NULL &&
		    !arx_guardian_install_current(o) && !prepared_context(p)) return 0;
		o->phase = ARX_GUARDIAN_INSTALL_UNSAFE;return -1;
	}
	if (!arx_guardian_install_current(o) &&
	    !arx_guardian_store_name(o->directory.descriptors[3], ARX_GUARDIAN_CANDIDATE_BASELINE, &observed) &&
	    same(&p->candidate, &observed) && !memcmp(p->armed, o->armed_bytes, sizeof(p->armed))) return 0;
	p->owner->phase = ARX_GUARDIAN_INSTALL_UNSAFE;
	p->owner->count = 0; memset(p->owner->labels, 0, sizeof(p->owner->labels));
	return -1;
}

/* Per-load contexts below borrow ONLY the original live owner's store fd. They
 * never acquire/close/adopt that directory or leave this private lifetime. Each
 * gets its own actual child, once-close bits, immutable input and PF transaction;
 * reusing the existing concrete loader body does not reset the initial history. */
enum activation_phase { ACT_PREPARING = 1, ACT_PREARMED, ACT_ATTEMPT, ACT_ACTIVE, ACT_RECOVERING, ACT_TERMINAL, ACT_UNSAFE, ACT_CLOSED };
struct arx_guardian_activation_prearm { struct arx_guardian_activation *owner; };
struct arx_guardian_activation {
 const struct arx_guardian_prepared_job *prepared;
 struct arx_guardian_watchdog *watchdog;
 struct arx_guardian_install_owner candidate, previous;
 struct arx_guardian_activation_prearm prearm;
 enum activation_phase phase;
 uint64_t deadline;
 int candidate_birth_attempted, previous_birth_attempted, recover_attempted;
 int terminal_attempted, terminal_fd, terminal_close_attempted;
 int administrator_fd, administrator_close_attempted, release_attempted;
 int lan_plan_attempted, lan_plan_ready;
 struct arx_guardian_lan_profile lan_profile;
 struct arx_guardian_install_owner *settled;
 struct arx_guardian_activation *previous_completed;
 const struct arx_guardian_v2_terminal *v2_terminal;
};
/* Implemented by the actual accepted-FD/private TLS-child owner, never a client
 * assertion/receipt callback or a registration point. */
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *, struct arx_guardian_activation *);
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *);
static int activation_unsafe(struct arx_guardian_activation *a)
{
 a->phase = ACT_UNSAFE;
 arx_guardian_watchdog_uncertain(a->watchdog);
 return -1;
}
static void load_init(struct arx_guardian_install_owner *l, struct arx_guardian_install_owner *base)
{
 memset(l,0,sizeof(*l));
 for(int i=0;i<ARX_INSTALL_FDS;i++) l->fd[i]=-1;
 for(int i=0;i<4;i++) l->boot.directory.descriptors[i]=l->directory.descriptors[i]=-1;
 l->boot.pending.store=l->boot.pending.unresolved_file=-1;
 l->authority.store=base->directory.descriptors[3];l->authority.unresolved_file=-1;
 /* Borrowed, not an independently acquired store owner. No store_release(l). */
 l->directory.descriptors[3]=base->directory.descriptors[3];
 l->selected=base->selected;
 memcpy(l->authority_bytes,base->authority_bytes,sizeof(l->authority_bytes));
 memcpy(l->armed_bytes,base->armed_bytes,sizeof(l->armed_bytes));
 l->v2=base->v2;l->v2_selection=base->v2_selection;
 l->phase=ARX_GUARDIAN_INSTALL_UNSAFE;
}
static int original_current(struct arx_guardian_activation *a)
{
 struct arx_guardian_install_owner *o=a->prepared->owner;
 struct arx_guardian_store_metadata directory;
 if(o->v2!=NULL)return arx_guardian_v2_store_same(o->v2,&o->directory)||
     authority_current(o)||arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) ? -1:0;
 return arx_guardian_store_stat(o->directory.descriptors[3],&directory) ||
     !identity(&o->staged_directory,&directory) || stage_file_current(o) ||
     arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM]) ? -1 : 0;
}
static int load_close(struct arx_guardian_install_owner *l)
{
 int failed=0;
 if(l->birth_uncertain || (l->child>0 && !l->reaped) || l->authority.unresolved_file>=0) return -1;
 if(l->ticket_open) {
  if(l->ticket_end_attempted) failed=1;
  else { l->ticket_end_attempted=1; if(arx_guardian_install_end(l->fd[ARX_INSTALL_PF],l->ticket)) failed=1; else l->ticket_open=0; }
 }
 for(int i=0;i<ARX_INSTALL_FDS;i++) if(close_file(l,(enum arx_guardian_install_fd)i)) failed=1;
 if(!failed) { l->phase=ARX_GUARDIAN_INSTALL_CLOSED;l->material_borrow_retired=1; }
 return failed ? -1 : 0;
}
/* Validate membership before dereferencing a selected map. Only the exact
 * embedded load of the latest completed actual attempt can remain current.
 * Older attempts and their original descriptor histories are never reused. */
static struct arx_guardian_install_owner *retained_map(struct arx_guardian_install_owner *o)
{
 struct arx_guardian_activation *a=o->completed;
 if(a==NULL || a->phase!=ACT_CLOSED || a->prepared->owner!=o ||
     a->watchdog->phase!=ARX_GUARDIAN_RELEASED || a->settled!=o->selected_map ||
     (a->settled!=&a->candidate && a->settled!=&a->previous)) return NULL;
 return a->settled;
}
static struct arx_guardian_install_owner *current_map(struct arx_guardian_install_owner *o)
{ return o==NULL ? NULL : o->selected_map==NULL ? o : retained_map(o); }
static int retained_current(struct arx_guardian_install_owner *o)
{
 struct arx_guardian_install_owner *l=retained_map(o);
 uint32_t number;unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
 if(l!=NULL && l->phase==ARX_GUARDIAN_INSTALL_MAPPED && l->reaped && !l->status &&
     l->ticket_open && !l->ticket_end_attempted &&
     arx_guardian_install_rule(l->fd[ARX_INSTALL_PF],l->ticket,l->count,&number,label)==0 &&
     !arx_guardian_install_running(l->fd[ARX_INSTALL_PF]) &&
     !arx_guardian_install_noanchors(l->fd[ARX_INSTALL_PF]) &&
     !arx_guardian_install_program_same(l->fd[ARX_INSTALL_PROGRAM]) &&
     !stage_current(l) && !authority_current(l) &&
     !memcmp(l->authority_bytes,o->authority_bytes,sizeof(o->authority_bytes))) return 0;
 o->phase=ARX_GUARDIAN_INSTALL_UNSAFE;return -1;
}
static int retained_release(struct arx_guardian_install_owner *o)
{
 struct arx_guardian_install_owner *l=retained_map(o);
 return l==NULL ? -1 : load_close(l);
}
static int retire_initial(struct arx_guardian_activation *a)
{
 struct arx_guardian_install_owner *base=a->prepared->owner,*o=current_map(base);
 if(o==NULL || !o->ticket_open || o->ticket_end_attempted || !o->reaped || o->status) return -1;
 o->ticket_end_attempted=1;
 if(arx_guardian_install_end(o->fd[ARX_INSTALL_PF],o->ticket)) return -1;
 o->ticket_open=0;
 if(close_file(o,ARX_INSTALL_PF)) return -1;
 o->material_borrow_retired=1;
 base->phase=ARX_GUARDIAN_INSTALL_ACTIVATING;
 return 0;
}
static int load_prepare(struct arx_guardian_activation *a, struct arx_guardian_install_owner *l, int previous)
{
 const unsigned char *r=a->prepared->armed;
 unsigned char *frame=NULL;
 struct arx_guardian_store_metadata named;
 size_t size,offset,count;
 int failed=-1;
 load_init(l,a->prepared->owner);
 if(original_current(a) || authority_current(l)) goto done;
 if(a->prepared->pending!=NULL) {
  l->material=arx_guardian_v2_pending_material(a->prepared->pending,
      previous ? ARX_GUARDIAN_V2_PREVIOUS : ARX_GUARDIAN_V2_CANDIDATE);
  if(l->material==NULL||material_frame(l->material,&frame,&size))goto done;
  offset=24+(size_t)length(frame+8)+length(frame+12);count=length(frame+16);
  if(offset>size||count>size-offset||labels(l,frame+offset,count))goto done;
  free(frame);frame=NULL;l->fd[ARX_INSTALL_PROGRAM]=arx_guardian_install_program();
  if(l->fd[ARX_INSTALL_PROGRAM]<3||arx_guardian_install_program_same(l->fd[ARX_INSTALL_PROGRAM])||
      original_current(a)||authority_current(l)||stage_current(l))goto done;
  failed=0;goto done;
 }
 if(!previous && (arx_guardian_store_name(l->authority.store,ARX_GUARDIAN_CANDIDATE_BASELINE,&named) ||
     !same(&a->prepared->candidate,&named))) goto done;
 if(baseline_frame(l,previous ? ARX_GUARDIAN_INITIAL_BASELINE : ARX_GUARDIAN_CANDIDATE_BASELINE,
     ARX_INSTALL_BASELINE,r+(previous ? 112 : 176),r+(previous ? 144 : 208),&frame,&size)) goto done;
 offset=24+(size_t)length(frame+8)+length(frame+12);count=length(frame+16);
 l->stage_slot=previous ? ARX_GUARDIAN_INITIAL_INSTALL_PF : ARX_GUARDIAN_CANDIDATE_INSTALL_PF;
 if(offset>size || count>size-offset || labels(l,frame+offset,count) || stage(l,frame+offset,count,!previous)) goto done;
 free(frame);frame=NULL;
 l->fd[ARX_INSTALL_PROGRAM]=arx_guardian_install_program();
 if(l->fd[ARX_INSTALL_PROGRAM]<3 || arx_guardian_install_program_same(l->fd[ARX_INSTALL_PROGRAM]) ||
     original_current(a) || authority_current(l)) goto done;
 failed=0;
 done:free(frame);return failed;
}
static int load_ready(struct arx_guardian_activation *a,struct arx_guardian_install_owner *l)
{
 return original_current(a) || stage_current(l) || authority_current(l) ||
     arx_guardian_install_program_same(l->fd[ARX_INSTALL_PROGRAM]) ? -1 : 0;
}
static int load_policy(struct arx_guardian_activation *a, struct arx_guardian_install_owner *l, int previous)
{
 if(l->child || l->birth_uncertain || l->reaped || load_ready(a,l)) return -1;
 if(previous) a->previous_birth_attempted=1;else a->candidate_birth_attempted=1;
 int input=l->material==NULL ? l->fd[ARX_INSTALL_INPUT] : arx_guardian_v2_material_input(l->material);
 if(input<3)return -1;
 l->child=arx_guardian_install_birth(input,l->fd[ARX_INSTALL_PROGRAM]);
 if(l->child==0) { l->birth_uncertain=1;return -1; }
 if(l->child<0 || finish(l) || original_current(a) ||
     arx_guardian_install_program_same(l->fd[ARX_INSTALL_PROGRAM]) || stage_current(l) || authority_current(l) || readback(l)) return -1;
 l->phase=ARX_GUARDIAN_INSTALL_MAPPED;return 0;
}
static int load_current(struct arx_guardian_activation *a, struct arx_guardian_install_owner *l)
{ return original_current(a) || arx_guardian_install_current(l) ? -1 : 0; }
const struct arx_guardian_activation_prearm *arx_guardian_activation_prepare(
    const struct arx_guardian_prepared_job *p,struct arx_guardian_watchdog *watchdog)
{
 struct arx_guardian_activation *a;
 if(arx_guardian_installed_admission() || p==NULL || watchdog==NULL ||
     watchdog->phase!=ARX_GUARDIAN_NEW || watchdog->period || watchdog->progress ||
     watchdog->last_clock || watchdog->admission_deadline || p->owner->activation!=NULL ||
     arx_guardian_install_preparation_current(p)) return NULL;
 a=calloc(1,sizeof(*a));if(a==NULL) return NULL;
 a->prepared=p;a->watchdog=watchdog;a->prearm.owner=a;
 a->terminal_fd=a->administrator_fd=-1;a->phase=ACT_PREPARING;
 load_init(&a->candidate,p->owner);load_init(&a->previous,p->owner);
 p->owner->activation=a;
 /* A candidate append changes the same directory. Advance only after the exact
  * durable named stage plus unchanged original stage/map/program/journal. Both
  * native inputs are pinned read-only before the FINAL old-ticket retirement.
  * Recovery can never reach a post-arm stage creation branch. */
 if(load_prepare(a,&a->candidate,0) ||
     (p->pending==NULL && appended(p->owner,ARX_GUARDIAN_CANDIDATE_INSTALL_PF,&a->candidate.staged)) ||
     load_prepare(a,&a->previous,1) || load_ready(a,&a->candidate) || load_ready(a,&a->previous) ||
     arx_guardian_install_current(p->owner) ||
     (p->pending!=NULL && prepared_context(p)) || retire_initial(a)) {
  activation_unsafe(a);return NULL;
 }
 a->phase=ACT_PREARMED;
 return &a->prearm;
}
struct arx_guardian_activation *arx_guardian_activation_begin(
    const struct arx_guardian_activation_prearm *prearm)
{
 struct arx_guardian_activation *a;
 struct arx_guardian_watchdog *watchdog;
 if(arx_guardian_installed_admission() || prearm==NULL || (a=prearm->owner)==NULL ||
     &a->prearm!=prearm || a->phase!=ACT_PREARMED || a->prepared->owner->activation!=a ||
     (watchdog=a->watchdog)==NULL || watchdog->phase!=ARX_GUARDIAN_ARMED) return NULL;
 a->phase=ACT_ATTEMPT;a->deadline=watchdog->admission_deadline;
 if(arx_guardian_watchdog_current(watchdog)) {
  if(watchdog->phase!=ARX_GUARDIAN_RECOVERING) activation_unsafe(a);
  return NULL;
 }
 if(load_ready(a,&a->candidate) || load_ready(a,&a->previous)) {
  activation_unsafe(a);return NULL;
 }
 if(arx_guardian_watchdog_heartbeat(watchdog)) {
  if(watchdog->phase!=ARX_GUARDIAN_RECOVERING) activation_unsafe(a);
  return NULL;
 }
 if(load_policy(a,&a->candidate,0)) {
  /* Only a known original birth outcome can ever enable one previous attempt.
   * Any unknown child/close, changed original target/program or journal keeps
   * the watchdog unsafe; no speculative restore can race old native work. */
  if(!a->candidate_birth_attempted || a->candidate.birth_uncertain ||
      (a->candidate.child>0 && !a->candidate.reaped) || original_current(a) ||
      authority_current(&a->candidate) || load_close(&a->candidate)) activation_unsafe(a);
  return NULL;
 }
 if(arx_guardian_watchdog_heartbeat(watchdog)) {
  if(watchdog->phase!=ARX_GUARDIAN_RECOVERING) activation_unsafe(a);
  return NULL;
 }
 a->phase=ACT_ACTIVE;
 return a;
}
int arx_guardian_activation_current(struct arx_guardian_activation *a)
{
 if(arx_guardian_installed_admission() || a==NULL || a->phase!=ACT_ACTIVE ||
     a->prepared->owner->activation!=a || a->watchdog->admission_deadline!=a->deadline) return -1;
 if(arx_guardian_watchdog_current(a->watchdog)) return -1;
 if(load_current(a,&a->candidate)) return activation_unsafe(a);
 return arx_guardian_watchdog_current(a->watchdog);
}
int arx_guardian_activation_binding(struct arx_guardian_activation *a,struct arx_guardian_activation_binding *out)
{
 if(out==NULL) return -1;
 memset(out,0,sizeof(*out));
 if(arx_guardian_activation_current(a)) return -1;
 memcpy(out->epoch,a->prepared->armed+8,32);memcpy(out->job,a->prepared->armed+48,32);
 memcpy(out->request,a->prepared->armed+304,32);memcpy(out->candidate_revision,a->prepared->armed+176,32);
 memcpy(out->candidate_bundle,a->prepared->armed+208,32);memcpy(out->reserved_commit,a->prepared->armed+336,32);
 memcpy(out->compiler_profile,a->prepared->armed+240,64);out->original_deadline=a->deadline;
 out->armed_sequence=0;for(unsigned i=0;i<8;i++)out->armed_sequence=(out->armed_sequence<<8)|a->prepared->armed[40+i];
 out->protocol_version=a->prepared->pending==NULL ? 1:2;
 if(arx_guardian_activation_current(a)) { memset(out,0,sizeof(*out));return -1; }
 return 0;
}
struct arx_guardian_verifier_job *arx_guardian_activation_verifier_job(struct arx_guardian_activation *a)
{ return arx_guardian_activation_current(a)||a->prepared->pending==NULL ? NULL:a->prepared->verifier_job; }
const struct arx_guardian_v2_pending *arx_guardian_activation_pending(struct arx_guardian_activation *a)
{ return arx_guardian_installed_admission()||a==NULL||a->prepared==NULL||
    a->prepared->owner->activation!=a||a->prepared->pending==NULL||
    (a->phase!=ACT_ACTIVE&&a->phase!=ACT_TERMINAL)||
    (a->watchdog->phase!=ARX_GUARDIAN_ARMED&&a->watchdog->phase!=ARX_GUARDIAN_COMMITTING&&
     a->watchdog->phase!=ARX_GUARDIAN_RELEASED) ? NULL:a->prepared->pending; }
int arx_guardian_activation_lan_profile(struct arx_guardian_activation *a,struct arx_guardian_lan_profile *out)
{
 if(out==NULL) return -1;
 memset(out,0,sizeof(*out));
 if(arx_guardian_activation_current(a)) return -1;
 if(!a->lan_plan_attempted) {
  a->lan_plan_attempted=1;
  int result=a->prepared->pending==NULL ?
      arx_guardian_lan_plan(a->candidate.fd[ARX_INSTALL_PF],a->candidate.ticket,a->candidate.count,
      (const unsigned char (*)[64])a->candidate.labels,&a->lan_profile) :
      arx_guardian_lan_plan_candidate(a,a->candidate.fd[ARX_INSTALL_PF],a->candidate.ticket,a->candidate.count,
      (const unsigned char (*)[64])a->candidate.labels,&a->lan_profile);
  if(result) return -1;
  a->lan_plan_ready=1;
 }
 if(!a->lan_plan_ready) return -1;
 memcpy(out,&a->lan_profile,sizeof(*out));
 if(arx_guardian_activation_current(a)) { memset(out,0,sizeof(*out));return -1; }
 return 0;
}
int arx_guardian_activation_lan_ingress(struct arx_guardian_activation *a,const struct arx_guardian_lan_profile *profile,int accepted)
{
 struct arx_guardian_lan_profile actual;
 if(arx_guardian_activation_lan_profile(a,&actual) || profile==NULL || memcmp(&actual,profile,sizeof(actual))) return -1;
 if(arx_guardian_lan_ingress(a->candidate.fd[ARX_INSTALL_PF],a->candidate.ticket,accepted,&actual)) return -1;
 return arx_guardian_activation_current(a);
}
int arx_guardian_activation_administrator(struct arx_guardian_activation *a,unsigned char *out)
{
 struct arx_guardian_store_metadata directory,name,opened,after,final;
 unsigned char record[104];int store;
 if(out==NULL) return -1;
 memset(out,0,104);
 if(arx_guardian_activation_current(a)) return -1;
 if(a->prepared->pending!=NULL) {
  unsigned char enrollment[512];
  if(arx_guardian_v2_enrollment(a->prepared->owner->v2,enrollment)||
      memcmp(enrollment+408,a->prepared->owner->administrator,104)||
      arx_guardian_activation_current(a))return activation_unsafe(a);
  memcpy(out,enrollment+408,104);return 0;
 }
 store=a->prepared->owner->directory.descriptors[3];
 if(arx_guardian_store_stat(store,&directory) ||
     arx_guardian_store_name(store,ARX_GUARDIAN_ADMINISTRATOR_VERIFIER,&name) || !regular(&name,104,directory.device)) goto bad;
 if(a->administrator_fd<0) {
  if(a->administrator_close_attempted) goto bad;
  a->administrator_fd=arx_guardian_store_open(store,ARX_GUARDIAN_ADMINISTRATOR_VERIFIER);
 }
 if(a->administrator_fd<3 || arx_guardian_store_stat(a->administrator_fd,&opened) || !same(&name,&opened) ||
     arx_guardian_initial_read(a->administrator_fd,record,sizeof(record),0)!=(ssize_t)sizeof(record) ||
     arx_guardian_store_stat(a->administrator_fd,&after) || !same(&opened,&after) ||
     arx_guardian_store_name(store,ARX_GUARDIAN_ADMINISTRATOR_VERIFIER,&final) || !same(&name,&final) ||
     arx_guardian_store_stat(store,&after) || !same(&directory,&after) ||
     memcmp(record,a->prepared->owner->administrator,sizeof(record)) || arx_guardian_activation_current(a)) goto bad;
 memcpy(out,record,sizeof(record));return 0;
 bad:return activation_unsafe(a);
}
/* Exact same-store terminal publication; caller can select neither bytes/path
 * nor outcome. Each branch below follows actual installed verification. */
static int terminal(struct arx_guardian_activation *a,int recovered,const unsigned char *recovery_commit,
    struct arx_guardian_lan_owner *lan)
{
 struct arx_guardian_install_owner *l=recovered ? &a->previous : &a->candidate;
 struct arx_guardian_store_metadata directory,empty,written,observed;
 struct arx_guardian_record record;
 unsigned char bytes[368],observed_bytes[368];
 int store=a->prepared->owner->directory.descriptors[3];
 if(a->terminal_attempted || load_current(a,l)) return activation_unsafe(a);
 a->terminal_attempted=1;
 if(a->prepared->pending!=NULL) {
  struct arx_guardian_install_owner *o=a->prepared->owner;
  struct arx_guardian_v2_selection selected;
  a->v2_terminal=recovered ? arx_guardian_v2_recover_prepare(a->prepared->pending,recovery_commit) :
      arx_guardian_v2_confirm_prepare(a->prepared->pending,lan);
  if(a->v2_terminal==NULL||arx_guardian_v2_terminal_file_sync(a->v2_terminal)||
      arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_FILE_SYNCED)||
      arx_guardian_v2_terminal_publish(a->v2_terminal)||
      arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_NAMESPACE_PUBLISHED)||
      arx_guardian_v2_terminal_directory_sync(a->v2_terminal)||
      arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_DIRECTORY_SYNCED)||
      arx_guardian_v2_terminal_verify(a->v2_terminal)||arx_guardian_v2_selected(o->v2,&selected))goto bad;
  o->v2_selection=l->v2_selection=selected;
  memcpy(o->authority_bytes,selected.manifest+544,368);memcpy(l->authority_bytes,o->authority_bytes,368);
#ifdef ARX_RUNTIME_SEALED
  if(o->network_enabled && arx_network_settle(o))goto bad;
#endif
  if(load_current(a,l)||arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_INSTALLATION_VERIFIED)||
      arx_guardian_watchdog_release(a->watchdog))goto bad;
  a->settled=l;a->phase=ACT_TERMINAL;o->phase=ARX_GUARDIAN_INSTALL_TERMINAL;return 0;
 }
 memcpy(bytes,a->prepared->armed,sizeof(bytes));memcpy(bytes,recovered ? "ARXRF01\n" : "ARXCF01\n",8);bytes[47]=2;
 if(recovered) memcpy(bytes+336,recovery_commit,32);
 if(arx_guardian_store_stat(store,&directory) || !identity(&a->prepared->owner->staged_directory,&directory)) goto bad;
 a->terminal_fd=arx_guardian_commit_open(store);
 if(a->terminal_fd<3 || arx_guardian_store_stat(a->terminal_fd,&empty) || !regular(&empty,0,directory.device) ||
     arx_guardian_commit_bytes(a->terminal_fd,bytes,sizeof(bytes))!=(ssize_t)sizeof(bytes) ||
     arx_guardian_store_stat(a->terminal_fd,&written) || !regular(&written,sizeof(bytes),directory.device) || !identity(&empty,&written) ||
     arx_guardian_store_bytes(a->terminal_fd,observed_bytes,sizeof(observed_bytes))!=(ssize_t)sizeof(observed_bytes) ||
     memcmp(bytes,observed_bytes,sizeof(bytes)) || arx_guardian_commit_file_sync(a->terminal_fd) ||
     arx_guardian_store_stat(a->terminal_fd,&observed) || !same(&written,&observed) ||
     arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_FILE_SYNCED)) goto bad;
 a->terminal_close_attempted=1;
 if(arx_guardian_store_close(a->terminal_fd)) goto bad;
 a->terminal_fd=-1;
 if(arx_guardian_store_name(store,ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD,&observed) || !same(&written,&observed) ||
     authority_current(l) || stage_file_current(l) || original_current(a) ||
     arx_guardian_commit_publish(store) || arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_NAMESPACE_PUBLISHED) ||
     arx_guardian_commit_directory_sync(store) || arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_DIRECTORY_SYNCED) ||
     arx_guardian_record_read(&l->authority,ARX_GUARDIAN_AUTHORITY_RECORD,&record,observed_bytes,a->watchdog) ||
     memcmp(bytes,observed_bytes,sizeof(bytes)) || arx_guardian_store_stat(store,&observed) || !identity(&directory,&observed)) goto bad;
 /* Only a known completed publication+dirsync+exact readback advances THIS
  * load's expected head/namespace. Initial PID/baseline history is untouched. */
 memcpy(l->authority_bytes,bytes,sizeof(bytes));l->staged_directory=observed;
 if(load_current(a,l) || arx_guardian_watchdog_progress(a->watchdog,ARX_GUARDIAN_INSTALLATION_VERIFIED) ||
     arx_guardian_watchdog_release(a->watchdog)) goto bad;
 a->settled=l;
 a->phase=ACT_TERMINAL;a->prepared->owner->phase=ARX_GUARDIAN_INSTALL_TERMINAL;
 return 0;
 bad:return activation_unsafe(a);
}
int arx_guardian_activation_confirm(struct arx_guardian_activation *a,struct arx_guardian_lan_owner *lan)
{
 if(arx_guardian_activation_current(a) || lan==NULL || arx_guardian_lan_confirm_consume(lan,a)) return -1;
#ifdef ARX_RUNTIME_SEALED
 if(!arx_network_ready(a->prepared->owner)) return -1;
#endif
 if(arx_guardian_watchdog_admit(a->watchdog)) return -1;
 return terminal(a,0,NULL,lan);
}
int arx_guardian_activation_recover(const struct arx_guardian_prepared_job *p,const unsigned char *commit)
{
 struct arx_guardian_activation *a;
 if(arx_guardian_installed_admission() || p==NULL || (a=p->owner->activation)==NULL || a->prepared!=p ||
     (a->phase!=ACT_ACTIVE && a->phase!=ACT_ATTEMPT) || a->recover_attempted ||
     (a->watchdog->phase!=ARX_GUARDIAN_ARMED && a->watchdog->phase!=ARX_GUARDIAN_RECOVERING) || !data_id(commit) ||
     !memcmp(commit,p->armed+80,32) || !memcmp(commit,p->armed+336,32) ||
     !memcmp(commit,p->armed+48,32) || !memcmp(commit,p->armed+304,32)) return -1;
 /* This one attempt is available only after every actually born candidate is
  * known retired and its read session/handles are known closed. No COMMITTING,
  * uncertain target, unknown child or unknown close can request restoration. */
 a->recover_attempted=1;
 if(original_current(a) || authority_current(&a->candidate) || load_close(&a->candidate) ||
     arx_guardian_watchdog_recover(a->watchdog)) return activation_unsafe(a);
 a->phase=ACT_RECOVERING;
 if(load_policy(a,&a->previous,1) || load_current(a,&a->previous) ||
     arx_guardian_watchdog_recovery_settle(a->watchdog)) return activation_unsafe(a);
 return terminal(a,1,commit,NULL);
}
int arx_guardian_activation_release(struct arx_guardian_activation *a)
{
 int bad=0;
 struct arx_guardian_install_owner *o,*unselected,*old;
 if(arx_guardian_installed_admission() || a==NULL || a->phase!=ACT_TERMINAL ||
     a->watchdog->phase!=ARX_GUARDIAN_RELEASED || a->release_attempted ||
     arx_guardian_lan_activation_retired(a)) return -1;
 if(a->settled!=&a->candidate && a->settled!=&a->previous) return -1;
 a->release_attempted=1;o=a->prepared->owner;
 unselected=a->settled==&a->candidate ? &a->previous : &a->candidate;
 if(load_close(unselected)) bad=1;
 if(a->administrator_fd>=0) {
  if(a->administrator_close_attempted) bad=1;
  else { a->administrator_close_attempted=1;if(arx_guardian_store_close(a->administrator_fd)) bad=1;else a->administrator_fd=-1; }
 }
 if(a->terminal_fd>=0) bad=1;
 if(bad) { a->phase=ACT_UNSAFE;return -1; }
 /* The terminal selector was verified against THIS actual loaded map before
  * watchdog disarm. Keep its original transaction/input/program continuously;
  * only known unselected cleanup and LAN retirement allow the handover. */
 if(load_current(a,a->settled)) { a->phase=ACT_UNSAFE;return -1; }
 old=current_map(o);
 if(old==NULL||(old!=o&&load_close(old))) { a->phase=ACT_UNSAFE;return -1; }
 memcpy(o->authority_bytes,a->settled->authority_bytes,sizeof(o->authority_bytes));
 o->staged_directory=a->settled->staged_directory;
 a->previous_completed=o->completed;o->completed=a;o->selected_map=a->settled;
 o->activation=NULL;a->phase=ACT_CLOSED;o->phase=ARX_GUARDIAN_INSTALL_MAPPED;
 if(arx_guardian_install_current(o))return -1;
 if(a->v2_terminal!=NULL) {
  if(arx_guardian_v2_terminal_finish(a->v2_terminal,o)){o->phase=ARX_GUARDIAN_INSTALL_UNSAFE;return -1;}
  if(unselected->material!=NULL && unselected->material!=a->settled->material &&
      arx_guardian_v2_material_retire(unselected->material,o)) {o->phase=ARX_GUARDIAN_INSTALL_UNSAFE;return -1;}
  o->plan=NULL;
 }
 return 0;
}

/* V2 root composition. Fixed gates deliberately precede every actual operation;
 * protected bytes and kernel snapshots remain DATA, not the absent joint
 * commissioning/boot/hardware/sole-producer qualification issuer. */
static void encode32(unsigned char *p,uint32_t n)
{ for(unsigned i=0;i<4;i++)p[3-i]=(unsigned char)(n>>(8*i)); }
static int digest_data(const unsigned char *b,size_t n,unsigned char out[32])
{ return arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH,b,n,out); }
static int material_frame(const struct arx_guardian_v2_material *m,unsigned char **out,size_t *size)
{
 unsigned char *b;size_t n=arx_guardian_v2_material_size(m);
 if(!out||!size||n<24||n>ARX_GUARDIAN_BASELINE_MAX)return -1;
 *out=NULL;*size=0;b=malloc(n);if(!b)return -1;
 for(size_t at=0;at<n;){size_t chunk=n-at;if(chunk>4096)chunk=4096;
  if(arx_guardian_v2_material_read(m,b+at,chunk,at)!=(ssize_t)chunk){free(b);return -1;}at+=chunk;}
 if(arx_guardian_initial_baseline_size(b)!=n||arx_guardian_v2_material_current(m)){free(b);return -1;}
 *out=b;*size=n;return 0;
}
static int boot_watchdog_idle(void)
{
 int period,automatic;
 return arx_guardian_period_read(&period)||period||
  arx_guardian_auto_read(&automatic)||automatic?-1:0;
}
int arx_guardian_install_boot_store_current(struct arx_guardian_install_owner *o,
 struct arx_guardian_v2_store *s)
{
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||!o||o!=actual_boot_owner||
  !s||o->v2!=s||o->phase!=ARX_GUARDIAN_INSTALL_UNSAFE||o->boot_complete||
  o->selected_map||o->completed||o->activation||o->plan||o->prepare_attempted||
  o->directory.phase!=ARX_GUARDIAN_STORE_OPEN||o->directory.descriptors[3]<3||
  arx_guardian_v2_store_same(s,&o->directory))return -1;
 return 0;
}
int arx_guardian_install_boot_loaded_current(struct arx_guardian_install_owner *o,
 struct arx_guardian_v2_store *s,const struct arx_guardian_v2_material *m)
{
 uint32_t number;unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
 /* The storage operation independently checks its exact expected selector.
  * Do not read it here: during a known rename/readback the root intentionally
  * still holds the old snapshot. This predicate proves the SAME loaded map. */
 if(arx_guardian_install_boot_store_current(o,s)||!o->v2_boot||!o->boot_map_ready||
  !m||o->material!=m||o->material_borrow_retired||o->birth_uncertain||o->child<=0||
  !o->reaped||o->status||!o->ticket_open||o->ticket_end_attempted||
  o->fd[ARX_INSTALL_PROGRAM]<3||o->fd[ARX_INSTALL_PF]<3||
  (o->close_attempted&((1U<<ARX_INSTALL_PROGRAM)|(1U<<ARX_INSTALL_PF)))||
  !o->count||o->count>ARX_GUARDIAN_INSTALL_RULES_MAX||
  arx_guardian_v2_material_current(m)||
  arx_guardian_install_rule(o->fd[ARX_INSTALL_PF],o->ticket,o->count,&number,label)!=0||
  arx_guardian_install_running(o->fd[ARX_INSTALL_PF])||
  arx_guardian_install_noanchors(o->fd[ARX_INSTALL_PF])||
  arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM])||
  boot_watchdog_idle())return -1;
 return arx_guardian_v2_material_current(m);
}
int arx_guardian_install_boot_entropy(struct arx_guardian_install_owner *o,
 struct arx_guardian_v2_store *s,unsigned char out[32])
{
 if(!out)return -1;memset(out,0,32);
 if(arx_guardian_install_boot_loaded_current(o,s,o?o->material:NULL)||
  !o->boot_entropy_limit||o->boot_entropy_limit>2||o->boot_entropy_calls>=o->boot_entropy_limit)return -1;
 o->boot_entropy_calls++;
 if(arx_guardian_install_entropy(out)||!data_id(out)||
  arx_guardian_install_boot_loaded_current(o,s,o->material)){memset(out,0,32);return -1;}
 return 0;
}
static int boot_snapshot(struct arx_guardian_install_owner *o)
{
 struct arx_guardian_v2_selection selected;
 if(arx_guardian_v2_boot_selected(o->v2_boot,&selected)||
  arx_guardian_v2_boot_material(o->v2_boot)!=o->material)return -1;
 o->v2_selection=selected;
 memcpy(o->authority_bytes,selected.manifest+(selected.kind=='P'?912:544),368);
 if(selected.kind=='P')memcpy(o->armed_bytes,selected.manifest+544,368);
 return authority_current(o);
}
int arx_guardian_install_boot_v2(struct arx_guardian_install_owner *o)
{
 unsigned char enrollment[512],*frame=NULL;size_t n,at,pf;int pending;
 /* Protected B/P/T bytes do NOT prove physical boot, old-producer retirement
  * or exclusive writer custody. Both unchanged gates still refuse. */
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||
  !fresh(o)||actual_boot_owner||boot_watchdog_idle())return -1;
 actual_boot_owner=o;o->phase=ARX_GUARDIAN_INSTALL_UNSAFE;
 if(arx_guardian_store_acquire(&o->directory)||
  arx_guardian_v2_store_begin(&o->directory,&o->v2)||
  arx_guardian_v2_enrollment(o->v2,enrollment)||
  arx_guardian_v2_boot_begin(o->v2,o,&o->v2_boot)||
  (o->material=arx_guardian_v2_boot_material(o->v2_boot))==NULL||boot_snapshot(o)||
  material_frame(o->material,&frame,&n))goto fail;
#ifdef ARX_RUNTIME_SEALED
 o->network_required=arx_network_managed(frame+24,length(frame+8));
#endif
 pending=o->v2_selection.kind=='P';o->boot_entropy_limit=pending?2:1;
 memcpy(o->administrator,enrollment+408,104);
 at=24+(size_t)length(frame+8)+length(frame+12);pf=length(frame+16);
 if(at>n||pf>n-at||labels(o,frame+at,pf))goto fail;
 free(frame);frame=NULL;
 o->fd[ARX_INSTALL_PROGRAM]=arx_guardian_install_program();
 int input=arx_guardian_v2_material_input(o->material);
 if(input<3||o->fd[ARX_INSTALL_PROGRAM]<3||arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM])||
  authority_current(o)||boot_watchdog_idle())goto fail;
 o->child=arx_guardian_install_birth(input,o->fd[ARX_INSTALL_PROGRAM]);
 if(!o->child){o->birth_uncertain=1;goto fail;}
 if(o->child<0||finish(o)||stage_current(o)||authority_current(o)||
  arx_guardian_install_program_same(o->fd[ARX_INSTALL_PROGRAM])||readback(o))goto fail;
 o->boot_map_ready=1;
 if(arx_guardian_install_boot_loaded_current(o,o->v2,o->material)||
  (pending&&(arx_guardian_v2_boot_recover(o->v2_boot)||boot_snapshot(o)))||
  arx_guardian_v2_boot_checkpoint(o->v2_boot)||boot_snapshot(o)||
  arx_guardian_install_boot_loaded_current(o,o->v2,o->material))goto fail;
 o->boot_complete=1;o->phase=ARX_GUARDIAN_INSTALL_MAPPED;return arx_guardian_install_current(o);
fail:
 free(frame);/* Preserve actual material/store/child ownership; no cleanup guess. */
 return -1;
}

/* Original identity only, including unsafe-state drain. This checks no current
 * map/selector and cannot turn a retained failed context into new work. */
static int service_owner(struct arx_guardian_install_owner *o)
{
 return arx_guardian_installed_admission()||arx_guardian_boot_admission()||
  !o||o!=actual_boot_owner||!o->boot_complete||!o->v2_boot||!o->v2||
  (o->phase!=ARX_GUARDIAN_INSTALL_MAPPED&&o->phase!=ARX_GUARDIAN_INSTALL_UNSAFE)||
  arx_guardian_v2_store_same(o->v2,&o->directory)?-1:0;
}
int arx_guardian_install_service_current(struct arx_guardian_install_owner *o)
{
 if(service_owner(o)||o->phase!=ARX_GUARDIAN_INSTALL_MAPPED||o->activation)return -1;
 return arx_guardian_install_current(o);
}
int arx_guardian_install_authority(struct arx_guardian_install_owner *o,
 struct arx_guardian_authority *out)
{
 struct arx_guardian_v2_selection s;
 if(out)memset(out,0,sizeof(*out));
 if(!out||arx_guardian_install_service_current(o)||arx_guardian_v2_selected(o->v2,&s)||
  s.kind=='P'||!data_id(s.epoch)||!data_id(s.revision)||
  memcmp(s.selector_digest,o->v2_selection.selector_digest,32)||
  arx_guardian_install_service_current(o))return -1;
 memcpy(out->epoch,s.epoch,32);memcpy(out->revision,s.revision,32);out->sequence=s.sequence;
 return 0;
}

enum plan_phase { PLAN_COMPILING=1,PLAN_READY,PLAN_SPENT,PLAN_FAILED };
struct arx_guardian_apply_plan {
 struct arx_guardian_install_owner *owner;
 const struct arx_guardian_compiler_attempt *compiler;
 struct arx_guardian_preapply_binding binding;
 struct arx_guardian_install_context context;
 struct arx_guardian_realtime created_utc;
 unsigned char administrator[104],key[64];
 struct arx_guardian_lan_profile lan;
 int lan_attempted,lan_ready;
 uint64_t last;
 enum plan_phase phase;
 int compiler_released;
 int grant_consumed;
 int observed;
};
static struct arx_guardian_apply_plan *plans[ARX_GUARDIAN_COMPILER_JOBS_MAX];
static unsigned plans_used;
static struct arx_guardian_apply_plan *registered_plan(const struct arx_guardian_apply_plan *p)
{ for(unsigned i=0;i<plans_used;i++)if(p==plans[i])return plans[i];return NULL; }
static int plan_capture(struct arx_guardian_apply_plan *p,struct arx_guardian_install_owner *map,
 unsigned char *snapshot,size_t cap,size_t *size,struct arx_guardian_install_context *out)
{
 if(p->observed)return arx_guardian_install_observed_capture(p->owner,map->fd[ARX_INSTALL_PF],map->ticket,map->count,snapshot,cap,size,out);
 if(snapshot||cap||size)return -1;
 return arx_guardian_install_context_capture(map->fd[ARX_INSTALL_PF],map->ticket,map->count,out);
}
int arx_guardian_install_plan_key_seen(struct arx_guardian_install_owner *o,const unsigned char key[64])
{
 if(service_owner(o)||!key||plans_used>ARX_GUARDIAN_COMPILER_JOBS_MAX)return -1;
 unsigned nonzero=0;
 for(unsigned i=0;i<64;i++) {
  if(!((key[i]>='0'&&key[i]<='9')||(key[i]>='a'&&key[i]<='f')))return -1;
  nonzero|=key[i]!='0';
 }
 if(!nonzero)return -1;
 for(unsigned i=0;i<plans_used;i++) {
  if(!plans[i])return -1;
  if(plans[i]->owner==o&&!memcmp(plans[i]->key,key,64))return 1;
 }
 return 0;
}
int arx_guardian_install_attempt_state(struct arx_guardian_install_owner *o,const unsigned char key[64],
 const struct arx_guardian_authority *expected,unsigned *phase,unsigned char id[32])
{
 if(phase)*phase=0;if(id)memset(id,0,32);
 if(!phase||!id||!key||!expected||!data_id(expected->epoch)||!data_id(expected->revision)||
  arx_guardian_install_service_current(o)||plans_used>ARX_GUARDIAN_COMPILER_JOBS_MAX)return -1;
 unsigned nz=0;
 for(unsigned i=0;i<64;i++){if(!((key[i]>='0'&&key[i]<='9')||(key[i]>='a'&&key[i]<='f')))return 1;nz|=key[i]!='0';}
 if(!nz)return 1;
 for(unsigned i=0;i<plans_used;i++){
  struct arx_guardian_apply_plan *p=plans[i];
  if(!p||p->owner!=o||memcmp(p->key,key,64))continue;
  if(p->binding.sequence!=expected->sequence||memcmp(p->binding.epoch,expected->epoch,32)||
   memcmp(p->binding.confirmed_revision,expected->revision,32))return 1;
  unsigned state=4;
  if(o->plan==p&&!p->grant_consumed&&p->phase==PLAN_COMPILING)state=1;
  else if(o->plan==p&&!p->grant_consumed&&p->phase==PLAN_READY&&!arx_guardian_apply_plan_current(p)){
   state=2;memcpy(id,p->binding.plan_id,32);
  }else if(p->phase==PLAN_FAILED&&p->compiler_released&&!p->grant_consumed&&o->plan!=p&&
   (!o->prepared||o->prepared->plan!=p)&&!arx_guardian_preapply_plan_retired(p)&&
   !arx_guardian_run_plan_borrow_retired(p))state=3;
  if(arx_guardian_install_service_current(o)){memset(id,0,32);return -1;}
  /* Only the actual last released activation on this owner can report a
   * result. A sequence jump or matching revision alone proves no outcome. */
  const struct arx_guardian_activation *a=o->completed;
  if(state==4&&p->phase==PLAN_SPENT&&p->grant_consumed&&a&&a->phase==ACT_CLOSED&&
     a->prepared&&a->prepared->plan==p&&a->watchdog&&a->watchdog->phase==ARX_GUARDIAN_RELEASED&&
     a->settled==o->selected_map&&(a->settled==&a->candidate||a->settled==&a->previous)){
   state=a->settled==&a->candidate?5:6;memcpy(id,p->binding.plan_id,32);
  }
  *phase=state;return 0;
 }
 return arx_guardian_install_service_current(o)?-1:1;
}
int arx_guardian_install_plan_expired(struct arx_guardian_install_owner *o,const unsigned char key[64],
 const struct arx_guardian_authority *expected,const unsigned char id[32],int *expired)
{
 if(expired)*expired=0;
 if(!expired||!key||!expected||!id||!data_id(id)||!data_id(expected->epoch)||!data_id(expected->revision)||
  arx_guardian_install_service_current(o)||plans_used>ARX_GUARDIAN_COMPILER_JOBS_MAX)return -1;
 int seen=arx_guardian_install_plan_key_seen(o,key);if(seen<=0)return seen<0?-1:1;
 for(unsigned i=0;i<plans_used;i++){
  struct arx_guardian_apply_plan *p=plans[i];uint64_t now;
  if(!p)return -1;
  if(p->owner!=o||memcmp(p->key,key,64))continue;
  if(!p->observed||p->binding.protocol_version!=2||p->binding.sequence!=expected->sequence||
   memcmp(p->binding.epoch,expected->epoch,32)||memcmp(p->binding.confirmed_revision,expected->revision,32)||
   memcmp(p->binding.plan_id,id,32)||p->grant_consumed||(o->prepared&&o->prepared->plan==p)||
   (p->phase!=PLAN_READY&&p->phase!=PLAN_FAILED))return 1;
  /* READY-only plan_context intentionally fails at expiry. This query uses
   * original membership/map/store and monotonic high-water, never that check
   * or UTC labels. It does not drain, close or release anything. */
  if(arx_guardian_clock(&now)||now<p->last||now<p->binding.created||
   p->binding.expires<=p->binding.created)return -1;
  p->last=now;
  if(arx_guardian_install_service_current(o))return -1;
  *expired=now>=p->binding.expires;return 0;
 }
 return arx_guardian_install_service_current(o)?-1:1;
}
int arx_guardian_install_plan_stop(struct arx_guardian_install_owner *o,const struct arx_guardian_apply_plan *view)
{
 struct arx_guardian_apply_plan *p=registered_plan(view);
 if(service_owner(o)||!p||p->owner!=o||o->plan!=p||o->activation||p->grant_consumed||
  (p->phase!=PLAN_COMPILING&&p->phase!=PLAN_READY&&p->phase!=PLAN_FAILED)||
  (o->prepared&&o->prepared->plan==p)||arx_guardian_preapply_plan_retired(p))return -1;
 /* Revocation never erases the key, releases a child, resets old preparation
  * history or clears owner.plan. The existing original drain owns all of that. */
 p->phase=PLAN_FAILED;return 0;
}
static int plan_resources_retired(struct arx_guardian_install_owner *o)
{ return o->plan==NULL || (registered_plan(o->plan)!=NULL && o->plan->compiler_released) ? 0:-1; }
static int plan_context(struct arx_guardian_apply_plan *p)
{
 struct arx_guardian_install_owner *o=p->owner,*map;
 struct arx_guardian_v2_selection s;struct arx_guardian_install_context observed;
 unsigned char enrollment[512];uint64_t now;
 if(o==NULL||o->plan!=p||o->v2==NULL||o->phase!=ARX_GUARDIAN_INSTALL_MAPPED||
  o->activation!=NULL||arx_guardian_install_current(o)||(map=current_map(o))==NULL||
  arx_guardian_v2_store_same(o->v2,&o->directory)||arx_guardian_v2_selected(o->v2,&s)||
  memcmp(s.selector_digest,p->binding.expected_selector,32)||s.kind=='P'||
  s.sequence!=p->binding.sequence||memcmp(s.epoch,p->binding.epoch,32)||
  arx_guardian_v2_enrollment(o->v2,enrollment)||memcmp(enrollment+408,p->administrator,104)||
  arx_guardian_clock(&now)||now<p->last||now>=p->binding.expires)goto fail;
 p->last=now;
 if(plan_capture(p,map,NULL,0,NULL,&observed)||
  memcmp(&observed,&p->context,sizeof(observed))||arx_guardian_install_current(o))goto fail;
 return 0;
fail:p->phase=PLAN_FAILED;return -1;
}
static int observed_request(struct arx_guardian_apply_plan *p,struct arx_guardian_install_owner *map,
 const unsigned char *policy,size_t count,unsigned char **out,size_t *length_out)
{
 unsigned char header[24],*frame=NULL;size_t total,policy_n,facts_n,snapshot_n=0;
 const struct arx_guardian_v2_material *m=map->material;*out=NULL;*length_out=0;
 if(!m||arx_guardian_v2_material_current(m)||
  arx_guardian_v2_material_read(m,header,sizeof(header),0)!=(ssize_t)sizeof(header))return -1;
 total=arx_guardian_v2_material_size(m);policy_n=length(header+8);facts_n=length(header+12);
 if(total<24||arx_guardian_initial_baseline_size(header)!=total||!facts_n||facts_n>64U*1024U||policy_n>256U*1024U)return -1;
 size_t capacity=20+count+facts_n+64U*1024U;
 if(capacity>ARX_GUARDIAN_COMPILER_REQUEST_MAX||(frame=malloc(capacity))==NULL)return -1;
 memcpy(frame,"ARXCQ02\n",8);encode32(frame+8,(uint32_t)count);encode32(frame+12,(uint32_t)facts_n);memcpy(frame+20,policy,count);
 for(size_t at=0;at<facts_n;){size_t chunk=facts_n-at;if(chunk>4096)chunk=4096;
  if(arx_guardian_v2_material_read(m,frame+20+count+at,chunk,24+policy_n+at)!=(ssize_t)chunk)goto fail;at+=chunk;}
 if(arx_guardian_v2_material_current(m)||current_map(p->owner)!=map||
  plan_capture(p,map,frame+20+count+facts_n,64U*1024U,&snapshot_n,&p->context)||!snapshot_n||snapshot_n>64U*1024U||
  arx_guardian_v2_material_current(m)||arx_guardian_install_current(p->owner)||current_map(p->owner)!=map)goto fail;
 encode32(frame+16,(uint32_t)snapshot_n);*out=frame;*length_out=20+count+facts_n+snapshot_n;return 0;
fail:free(frame);return -1;
}
static const struct arx_guardian_apply_plan *plan_begin_at(
 struct arx_guardian_install_owner *o,const unsigned char *request,size_t n,const unsigned char key[64],
 const struct arx_guardian_authority *expected,int *stale,const struct arx_guardian_apply_plan **reserved,int observed)
{
 struct arx_guardian_apply_plan *p;struct arx_guardian_v2_selection s;
 struct arx_guardian_install_owner *map;unsigned char enrollment[512];uint64_t now;
 if(stale)*stale=0;if(reserved)*reserved=NULL;
 if(expected&&arx_guardian_install_service_current(o))return NULL;
 if(arx_guardian_installed_admission()||!o||!key||!request||
  (observed?(!n||n>256U*1024U):(n<18||n>ARX_GUARDIAN_COMPILER_DECLARED_REQUEST_MAX||
   memcmp(request,"ARXCQ01\n",8)||!length(request+8)||length(request+8)>256U*1024U||
   !length(request+12)||length(request+12)>64U*1024U||n!=16U+(size_t)length(request+8)+length(request+12)))||
  plans_used==ARX_GUARDIAN_COMPILER_JOBS_MAX||o->plan!=NULL||o->v2==NULL||o->activation!=NULL||
  arx_guardian_install_current(o)||(map=current_map(o))==NULL||
  arx_guardian_v2_store_same(o->v2,&o->directory)||arx_guardian_v2_selected(o->v2,&s)||
  s.kind=='P'||s.sequence>UINT64_MAX-2||arx_guardian_v2_enrollment(o->v2,enrollment)||
  memcmp(enrollment+408,o->administrator,104))return NULL;
 if(expected){
  if(!data_id(expected->epoch)||!data_id(expected->revision)||arx_guardian_install_service_current(o))return NULL;
  if(expected->sequence!=s.sequence||memcmp(expected->epoch,s.epoch,32)||memcmp(expected->revision,s.revision,32)){
   if(stale)*stale=1;return NULL;
  }
 }
 if(arx_guardian_clock(&now)||now>UINT64_MAX-UINT64_C(300000000000))return NULL;
 unsigned nonzero=0;
 for(unsigned i=0;i<64;i++){if(!((key[i]>='0'&&key[i]<='9')||(key[i]>='a'&&key[i]<='f')))return NULL;nonzero|=key[i]!='0';}
 if(!nonzero||arx_guardian_install_plan_key_seen(o,key)!=0)return NULL;
 struct arx_guardian_realtime created_utc;
 if(arx_guardian_plan_realtime(&created_utc)||created_utc.seconds>ARX_GUARDIAN_PLAN_UTC_MAX||
  created_utc.nanoseconds>=1000000000U)return NULL;
 p=calloc(1,sizeof(*p));if(!p)return NULL;
 plans[plans_used++]=p;o->plan=p;p->owner=o;p->last=now;p->phase=PLAN_COMPILING;
 p->observed=observed;
 p->created_utc=created_utc;
 if(reserved)*reserved=p;
 p->binding.protocol_version=2;p->binding.sequence=s.sequence;p->binding.created=now;
 p->binding.expires=now+UINT64_C(300000000000);
 memcpy(p->binding.epoch,s.epoch,32);memcpy(p->binding.confirmed_revision,s.revision,32);
 memcpy(p->binding.confirmed_bundle,s.bundle,32);memcpy(p->binding.expected_selector,s.selector_digest,32);
 memcpy(p->administrator,enrollment+408,104);memcpy(p->key,key,64);
 unsigned char *ids[]={p->binding.plan_id,p->binding.request_id,p->binding.job,p->binding.reserved_commit};
 for(unsigned i=0;i<4;i++){
  if(arx_guardian_install_entropy(ids[i])||!data_id(ids[i])||!memcmp(ids[i],s.epoch,32)||!memcmp(ids[i],s.commit,32))goto fail;
  for(unsigned j=0;j<i;j++)if(!memcmp(ids[i],ids[j],32))goto fail;
  for(unsigned j=0;j+1<plans_used;j++)if(!memcmp(ids[i],plans[j]->binding.plan_id,32)||!memcmp(ids[i],plans[j]->binding.request_id,32)||
   !memcmp(ids[i],plans[j]->binding.job,32)||!memcmp(ids[i],plans[j]->binding.reserved_commit,32))goto fail;
 }
 unsigned char *generated=NULL;const unsigned char *input=request;size_t input_n=n;
 if(observed){if(observed_request(p,map,request,n,&generated,&input_n))goto fail;input=generated;}
 else if(plan_capture(p,map,NULL,0,NULL,&p->context))goto fail;
 int result=arx_guardian_install_current(o)?-1:arx_guardian_compiler_attempt_begin(input,input_n,&p->compiler);
 free(generated);if(result)goto fail;
 memcpy(p->binding.native_binding,p->context.native,32);memcpy(p->binding.topology_binding,p->context.topology,32);
 return p;
fail:p->phase=PLAN_FAILED;return NULL;
}
const struct arx_guardian_apply_plan *arx_guardian_install_plan_begin(
 struct arx_guardian_install_owner *o,const unsigned char *request,size_t n,const unsigned char key[64])
{return plan_begin_at(o,request,n,key,NULL,NULL,NULL,0);}
int arx_guardian_install_plan_begin_at(struct arx_guardian_install_owner *o,
 const unsigned char *request,size_t n,const unsigned char key[64],
 const struct arx_guardian_authority *expected,const struct arx_guardian_apply_plan **out)
{
 int stale=0;
 if(out)*out=NULL;
 if(!out||!expected)return -1;
 return plan_begin_at(o,request,n,key,expected,&stale,out,0)!=NULL?0:stale?1:-1;
}
int arx_guardian_install_plan_observed_begin_at(struct arx_guardian_install_owner *o,
 const unsigned char *policy,size_t n,const unsigned char key[64],const struct arx_guardian_authority *expected,const struct arx_guardian_apply_plan **out)
{
 int stale=0;if(out)*out=NULL;if(!out||!expected)return -1;
 return plan_begin_at(o,policy,n,key,expected,&stale,out,1)!=NULL?0:stale?1:-1;
}
static int plan_hashes(struct arx_guardian_apply_plan *p,const unsigned char *frame,size_t n)
{
 static const unsigned char domain[]="arxwall-preapply-request-v2\n",key_domain[]="arxwall-preapply-key-v1\n";
 size_t policy=length(frame+8),facts=length(frame+12),pf=length(frame+16),amount=sizeof(domain)-1+8+policy+facts+98;
 unsigned char *normalized=malloc(amount),keybytes[sizeof(key_domain)-1+4+64];
 if(!normalized)return -1;
 size_t at=0;memcpy(normalized,domain,sizeof(domain)-1);at+=sizeof(domain)-1;
 encode32(normalized+at,(uint32_t)policy);encode32(normalized+at+4,(uint32_t)facts);at+=8;
 memcpy(normalized+at,frame+24,policy+facts);at+=policy+facts;
 memcpy(normalized+at,p->binding.expected_selector,32);memcpy(normalized+at+32,p->context.native,32);
 memcpy(normalized+at+64,p->context.topology,32);normalized[at+96]=1;normalized[at+97]=1;
 int result=digest_data(normalized,amount,p->binding.normalized_request);free(normalized);
 memcpy(keybytes,key_domain,sizeof(key_domain)-1);encode32(keybytes+sizeof(key_domain)-1,64);
 memcpy(keybytes+sizeof(key_domain)-1+4,p->key,64);
 if(result||digest_data(keybytes,sizeof(keybytes),p->binding.key_digest)||
  arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,frame+24,policy,p->binding.candidate_revision)||
  digest_data(frame,n,p->binding.compiler_hash)||digest_data(frame+24+policy+facts,pf,p->binding.pf_hash))return -1;
 memcpy(p->binding.candidate_bundle,p->binding.compiler_hash,32);
 memcpy(p->binding.compiler_profile,p->owner->authority_bytes+240,64);return 0;
}
int arx_guardian_install_plan_step(const struct arx_guardian_apply_plan *view)
{
 struct arx_guardian_apply_plan *p=registered_plan(view);size_t n=0;const unsigned char *frame;
 if(arx_guardian_installed_admission()||!p||p->phase!=PLAN_COMPILING)return -1;
 if(plan_context(p))goto fail;
 int result=arx_guardian_compiler_attempt_step(p->compiler);if(result==0)return 0;if(result!=1)goto fail;
 frame=arx_guardian_compiler_attempt_output(p->compiler,&n);
 if(!frame||n<24||n>ARX_GUARDIAN_BASELINE_MAX||arx_guardian_initial_baseline_size(frame)!=n||
  plan_hashes(p,frame,n)||plan_context(p)||arx_guardian_compiler_attempt_current(p->compiler))goto fail;
 if(!memcmp(p->binding.candidate_revision,p->binding.confirmed_revision,32)&&
  !memcmp(p->binding.candidate_bundle,p->binding.confirmed_bundle,32))goto fail;
#ifdef ARX_RUNTIME_SEALED
 if(arx_network_plan(p->owner,frame+24,length(frame+8),p->binding.candidate_revision))goto fail;
#endif
 p->phase=PLAN_READY;return 1;
fail:p->phase=PLAN_FAILED;return -1;
}
const struct arx_guardian_apply_plan *arx_guardian_install_apply_plan(struct arx_guardian_install_owner *o)
{ return arx_guardian_installed_admission()||!o||!o->plan||arx_guardian_apply_plan_current(o->plan)?NULL:o->plan; }
int arx_guardian_apply_plan_current(const struct arx_guardian_apply_plan *view)
{
 struct arx_guardian_apply_plan *p=registered_plan(view);
 return arx_guardian_installed_admission()||!p||p->phase!=PLAN_READY||plan_context(p)||
  arx_guardian_compiler_attempt_current(p->compiler)?-1:0;
}
int arx_guardian_apply_plan_binding(const struct arx_guardian_apply_plan *p,struct arx_guardian_preapply_binding *out)
{if(out)memset(out,0,sizeof(*out));if(!out||arx_guardian_apply_plan_current(p))return -1;*out=p->binding;return 0;}
int arx_guardian_apply_plan_time(const struct arx_guardian_apply_plan *view,struct arx_guardian_realtime *out)
{
 if(out)memset(out,0,sizeof(*out));
 if(!out||arx_guardian_apply_plan_current(view))return -1;
 struct arx_guardian_apply_plan *p=registered_plan(view);
 if(!p||p->created_utc.seconds>ARX_GUARDIAN_PLAN_UTC_MAX||p->created_utc.nanoseconds>=1000000000U)return -1;
 *out=p->created_utc;return 0;
}
static int plan_view_parts(const struct arx_guardian_apply_plan *view,struct arx_guardian_plan_view *out,
 const struct arx_guardian_v2_material **material,const unsigned char **frame)
{
 unsigned char header[24];size_t n=0,total,bytes;struct arx_guardian_install_owner *map;
 struct arx_guardian_v2_selection selected;
 if(out)memset(out,0,sizeof(*out));
 struct arx_guardian_apply_plan *p=registered_plan(view);
 if(!out||!p||!p->observed||arx_guardian_apply_plan_current(p)||(map=current_map(p->owner))==NULL||
  !map->material||arx_guardian_v2_material_current(map->material)||
  arx_guardian_v2_selected(p->owner->v2,&selected)||selected.kind=='P'||
  memcmp(selected.selector_digest,p->binding.expected_selector,32)||
  memcmp(selected.revision,p->binding.confirmed_revision,32)||memcmp(selected.bundle,p->binding.confirmed_bundle,32))return -1;
 const unsigned char *b=arx_guardian_compiler_attempt_output(p->compiler,&n);
 if(!b||n<24||arx_guardian_initial_baseline_size(b)!=n||
  arx_guardian_v2_material_read(map->material,header,sizeof(header),0)!=(ssize_t)sizeof(header)||
  (bytes=arx_guardian_v2_material_size(map->material))<24||arx_guardian_initial_baseline_size(header)!=bytes)return -1;
 uint32_t policy=length(b+8),facts=length(b+12),pf=length(b+16),review=length(b+20),before=length(header+8);
 total=(size_t)before+policy+facts+review;
 if(!before||before>256U*1024U||!policy||policy>256U*1024U||!facts||facts>64U*1024U||
  !review||review>2U*1024U*1024U||!pf||pf>1024U*1024U||total>ARX_GUARDIAN_PLAN_VIEW_MAX||
  arx_guardian_apply_plan_current(p)||arx_guardian_v2_material_current(map->material)||
  current_map(p->owner)!=map||!map->count||map->count>4096)return -1;
 out->confirmed_facts=length(header+12);
 if(!out->confirmed_facts||out->confirmed_facts>64U*1024U||24U+before+out->confirmed_facts>bytes)return -1;
 out->binding=p->binding;out->ticket=map->ticket;out->count=map->count;
 out->lengths[0]=before;out->lengths[1]=policy;out->lengths[2]=facts;out->lengths[3]=review;
 if(material)*material=map->material;if(frame)*frame=b;return 0;
}
int arx_guardian_apply_plan_view(const struct arx_guardian_apply_plan *p,struct arx_guardian_plan_view *out)
{return plan_view_parts(p,out,NULL,NULL);}
int arx_guardian_apply_plan_facts_read(const struct arx_guardian_apply_plan *p,size_t at,unsigned char *out,size_t n)
{
 struct arx_guardian_plan_view v;const struct arx_guardian_v2_material *m;
 if(out&&n<=4096)memset(out,0,n);
 if(!out||!n||n>4096||plan_view_parts(p,&v,&m,NULL)||at>v.confirmed_facts||n>v.confirmed_facts-at)return -1;
 if(arx_guardian_v2_material_read(m,out,n,24+v.lengths[0]+at)!=(ssize_t)n||
    arx_guardian_apply_plan_current(p)||arx_guardian_v2_material_current(m)){memset(out,0,n);return -1;}
 return (int)n;
}
int arx_guardian_apply_plan_view_read(const struct arx_guardian_apply_plan *p,unsigned part,size_t at,unsigned char *out,size_t n)
{
 struct arx_guardian_plan_view v;const struct arx_guardian_v2_material *m;const unsigned char *b;
 if(out&&n<=4096)memset(out,0,n);
 if(!out||!n||n>4096||part>3||plan_view_parts(p,&v,&m,&b)||at>v.lengths[part]||n>v.lengths[part]-at)return -1;
 if(part==0){if(arx_guardian_v2_material_read(m,out,n,24+at)!=(ssize_t)n)return -1;}
 else{
  size_t offset=24;
  if(part>=2)offset+=length(b+8);
  if(part==3)offset+=(size_t)length(b+12)+length(b+16);
  memcpy(out,b+offset+at,n);
 }
 if(arx_guardian_apply_plan_current(p)||arx_guardian_v2_material_current(m)){memset(out,0,n);return -1;}
 return (int)n;
}
const unsigned char *arx_guardian_apply_plan_compiler(const struct arx_guardian_apply_plan *p,size_t *n)
{if(n)*n=0;return !n||arx_guardian_apply_plan_current(p)?NULL:arx_guardian_compiler_attempt_output(p->compiler,n);}
const struct arx_guardian_compiler_attempt *arx_guardian_apply_plan_compiler_attempt(const struct arx_guardian_apply_plan *p)
{return arx_guardian_apply_plan_current(p)?NULL:p->compiler;}
int arx_guardian_apply_plan_verifier(const struct arx_guardian_apply_plan *p,unsigned char out[104])
{if(out)memset(out,0,104);if(!out||arx_guardian_apply_plan_current(p))return -1;memcpy(out,p->administrator,104);return 0;}
int arx_guardian_apply_plan_lan(const struct arx_guardian_apply_plan *view,struct arx_guardian_lan_profile *out)
{
 struct arx_guardian_apply_plan *p=registered_plan(view);struct arx_guardian_install_owner *m;
 if(out)memset(out,0,sizeof(*out));if(!out||!p||arx_guardian_apply_plan_current(p)||(m=current_map(p->owner))==NULL)return -1;
 if(!p->lan_attempted){p->lan_attempted=1;
  if(arx_guardian_lan_plan_review(p,m->fd[ARX_INSTALL_PF],m->ticket,m->count,(const unsigned char (*)[64])m->labels,&p->lan))return -1;
  p->lan_ready=1;}
 if(!p->lan_ready||arx_guardian_apply_plan_current(p))return -1;*out=p->lan;return 0;
}
int arx_guardian_apply_plan_ingress(const struct arx_guardian_apply_plan *p,int accepted)
{
 struct arx_guardian_lan_profile profile;struct arx_guardian_install_owner *m;
 if(arx_guardian_apply_plan_lan(p,&profile)||(m=current_map(p->owner))==NULL||
  arx_guardian_lan_ingress(m->fd[ARX_INSTALL_PF],m->ticket,accepted,&profile))return -1;
 return arx_guardian_apply_plan_current(p);
}
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_authorized(
 struct arx_guardian_install_owner *o,struct arx_guardian_apply_grant *grant)
{
 struct arx_guardian_apply_plan *plan;struct arx_guardian_prepared_job *p;
 struct arx_guardian_v2_apply_binding b;struct arx_guardian_v2_selection selected;
 if(arx_guardian_installed_admission()||!o||!grant||(plan=o->plan)==NULL||
  !plan->observed||arx_guardian_apply_plan_current(plan)||o->activation!=NULL)return NULL;
 p=calloc(1,sizeof(*p));if(!p)return NULL;
 /* Once consumption succeeds, every failure remains spent. No durability call
  * occurs before the actual same-plan grant is consumed and its resources known. */
 if(arx_guardian_preapply_grant_consume(grant,plan)){free(p);return NULL;}
 plan->grant_consumed=1;
 memset(&b,0,sizeof(b));p->owner=o;p->plan=plan;o->prepared=p;o->prepare_attempted=1;
 p->verifier_job=arx_guardian_preapply_grant_job(grant,plan);
 if(!p->verifier_job||arx_guardian_preapply_grant_operation(grant,plan,b.operation)||
  arx_guardian_preapply_grant_action(grant,plan,b.action_digest)||
  digest_data(plan->administrator,104,b.principal)||plan_context(plan)||
  arx_guardian_compiler_attempt_current(plan->compiler))goto fail;
 memcpy(b.request,plan->binding.normalized_request,32);memcpy(b.plan,plan->binding.plan_id,32);
 memcpy(b.job,plan->binding.job,32);memcpy(b.request_id,plan->binding.request_id,32);
 memcpy(b.commit,plan->binding.reserved_commit,32);memcpy(b.key_digest,plan->binding.key_digest,32);
 memcpy(b.expected_selector_digest,plan->binding.expected_selector,32);memcpy(b.candidate_bundle,plan->binding.candidate_bundle,32);
 if((p->pending=arx_guardian_v2_pending_prepare(o->v2,plan->compiler,&b))==NULL||
  arx_guardian_compiler_attempt_current(plan->compiler)||
  arx_guardian_v2_pending_selected(p->pending,&selected)||
  memcmp(selected.manifest+544+48,b.job,32)||memcmp(selected.manifest+544+304,b.request_id,32)||
  memcmp(selected.manifest+544+336,b.commit,32)||
  arx_guardian_compiler_attempt_release(plan->compiler))goto fail;
 plan->compiler_released=1;
 if(arx_guardian_v2_pending_publish(p->pending))goto fail;
 /* Only known exact own publication advances this actual owner's expectation. */
 if(arx_guardian_v2_selected(o->v2,&o->v2_selection)||
  memcmp(o->v2_selection.selector,selected.selector,sizeof(selected.selector)))goto fail;
 memcpy(p->armed,selected.manifest+544,368);memcpy(o->armed_bytes,p->armed,368);
 struct arx_guardian_install_owner *map=current_map(o);
 if(map==NULL)goto fail;
 map->v2_selection=o->v2_selection;memcpy(map->armed_bytes,p->armed,368);
 plan->phase=PLAN_SPENT;o->phase=ARX_GUARDIAN_INSTALL_PREPARED;p->ready=1;
 if(arx_guardian_install_preparation_current(p))goto fail;
 return p;
fail:plan->phase=PLAN_FAILED;o->phase=ARX_GUARDIAN_INSTALL_UNSAFE;return NULL;
}
/* Drain only a failed original compiler attempt. Never reset it or infer that
 * failure means NoChild. A consumed grant/uncertain durable preparation is not
 * refunded into another apply; its install owner stays held. */
int arx_guardian_install_plan_retire(const struct arx_guardian_apply_plan *view)
{
 struct arx_guardian_apply_plan *p=registered_plan(view);
 if(arx_guardian_installed_admission()||p==NULL||p->phase!=PLAN_FAILED||
  p->owner->plan!=p||arx_guardian_preapply_plan_retired(p))return -1;
 if(!p->compiler_released) {
  if(p->compiler!=NULL) {
   int status=arx_guardian_compiler_attempt_step(p->compiler);
   if(status==0)return 0;
   if(arx_guardian_compiler_attempt_release(p->compiler))return -1;
  }
  p->compiler_released=1;
 }
 if(!p->grant_consumed&&p->owner->phase==ARX_GUARDIAN_INSTALL_MAPPED&&
  !arx_guardian_install_current(p->owner))p->owner->plan=NULL;
 return 1;
}

static int prepared_context(const struct arx_guardian_prepared_job *p)
{
 struct arx_guardian_install_owner *o=p->owner,*map=current_map(o);
 struct arx_guardian_install_context observed;unsigned char enrollment[512];uint64_t now;
 struct arx_guardian_apply_plan *plan=registered_plan(p->plan);
 if(registered_plan(plan)==NULL||plan->owner!=o||plan->phase!=PLAN_SPENT||
  !plan->compiler_released||map==NULL||p->pending==NULL||arx_guardian_v2_current(o->v2)||
  arx_guardian_v2_enrollment(o->v2,enrollment)||memcmp(enrollment+408,plan->administrator,104)||
  arx_guardian_clock(&now)||now<plan->last||now>=plan->binding.expires||
  plan_capture(plan,map,NULL,0,NULL,&observed)||
  memcmp(&observed,&plan->context,sizeof(observed)))return -1;
 plan->last=now;return 0;
}
static int borrows_material(const struct arx_guardian_install_owner *l,const struct arx_guardian_v2_material *m)
{ return l->material==m&&!l->material_borrow_retired; }
int arx_guardian_install_material_retired(struct arx_guardian_install_owner *o,const struct arx_guardian_v2_material *m)
{
 if(arx_guardian_installed_admission()||o==NULL||o->v2==NULL||m==NULL||
  arx_guardian_v2_store_same(o->v2,&o->directory)||borrows_material(o,m))return -1;
 if(o->activation!=NULL&&(borrows_material(&o->activation->candidate,m)||borrows_material(&o->activation->previous,m)))return -1;
 unsigned count=0;
 for(struct arx_guardian_activation *a=o->completed;a!=NULL;a=a->previous_completed) {
  if(++count>ARX_GUARDIAN_COMPILER_JOBS_MAX||a->prepared->owner!=o||a->phase!=ACT_CLOSED||
   borrows_material(&a->candidate,m)||borrows_material(&a->previous,m))return -1;
 }
 return 0;
}
int arx_guardian_install_retention_current(struct arx_guardian_install_owner *o,struct arx_guardian_v2_store *s)
{
 int period,automatic;
 if(arx_guardian_installed_admission()||o==NULL||o->v2!=s||s==NULL||
  o->phase!=ARX_GUARDIAN_INSTALL_MAPPED||o->activation!=NULL||plan_resources_retired(o)||
  arx_guardian_v2_store_same(s,&o->directory)||arx_guardian_install_current(o)||
  arx_guardian_period_read(&period)||period||arx_guardian_auto_read(&automatic)||automatic)return -1;
 if(o->completed!=NULL&&(o->completed->phase!=ACT_CLOSED||
  o->completed->watchdog->phase!=ARX_GUARDIAN_RELEASED||arx_guardian_lan_activation_retired(o->completed)))return -1;
 return arx_guardian_install_current(o);
}
static int load_retired(const struct arx_guardian_install_owner *l)
{
 if(l->birth_uncertain||(l->child>0&&!l->reaped)||l->ticket_open)return -1;
 for(unsigned i=0;i<ARX_INSTALL_FDS;i++)if(l->fd[i]>=0)return -1;
 return l->material!=NULL&&!l->material_borrow_retired ? -1:0;
}
int arx_guardian_install_store_retired(struct arx_guardian_install_owner *o,struct arx_guardian_v2_store *s)
{
 if(arx_guardian_installed_admission()||o==NULL||o->v2!=s||s==NULL||
  o->phase!=ARX_GUARDIAN_INSTALL_UNSAFE||o->activation!=NULL||plan_resources_retired(o)||
  arx_guardian_v2_store_same(s,&o->directory)||load_retired(o))return -1;
 unsigned count=0;
 for(struct arx_guardian_activation *a=o->completed;a!=NULL;a=a->previous_completed) {
  if(++count>ARX_GUARDIAN_COMPILER_JOBS_MAX||a->prepared->owner!=o||a->phase!=ACT_CLOSED||
   a->watchdog->phase!=ARX_GUARDIAN_RELEASED||arx_guardian_lan_activation_retired(a)||
   load_retired(&a->candidate)||load_retired(&a->previous))return -1;
 }
 return 0;
}
