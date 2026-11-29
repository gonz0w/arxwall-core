/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_STORE_V2_H
#define ARX_GUARDIAN_STORE_V2_H
#include "store-open.h"
#include "store-platform.h"
#include "compiler.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Private source-contract freeze, not native capacity/authority admission. */
#define ARX_GUARDIAN_V2_JOBS_MAX 4096U
#define ARX_GUARDIAN_V2_GENERATIONS_MAX 16384U
#define ARX_GUARDIAN_V2_BYTES_MAX UINT64_C(1073741824)
#define ARX_GUARDIAN_V2_ENROLLMENT_BYTES 512U
#define ARX_GUARDIAN_V2_MANIFEST_BYTES 1536U
#define ARX_GUARDIAN_V2_SELECTOR_BYTES 160U
#define ARX_GUARDIAN_V2_CONFIRMATION_BYTES 256U
#define ARX_GUARDIAN_V2_RETENTION_NS UINT64_C(86400000000000)

struct arx_guardian_v2_store;
struct arx_guardian_v2_pending;
struct arx_guardian_v2_terminal;
struct arx_guardian_v2_material;
struct arx_guardian_v2_boot;
struct arx_guardian_install_owner;
struct arx_guardian_lan_owner;

/* Exact DATA from SAME actual consumed preapply grant, never an auth receipt.
 * Store checks unchanged selector/candidate and uses these reserved IDs verbatim. */
struct arx_guardian_v2_apply_binding {
	unsigned char principal[32], operation[32], request[32];
	unsigned char plan[32], job[32], request_id[32], commit[32];
	unsigned char key_digest[32], expected_selector_digest[32];
	unsigned char action_digest[32], candidate_bundle[32];
};
/* Parsed protected DATA only. This struct cannot construct a store/map owner. */
struct arx_guardian_v2_selection {
	unsigned char selector[ARX_GUARDIAN_V2_SELECTOR_BYTES];
	unsigned char manifest[ARX_GUARDIAN_V2_MANIFEST_BYTES];
	unsigned char selector_digest[32], generation_digest[32];
	unsigned char enrollment_digest[32], instance[32], epoch[32];
	unsigned char revision[32], bundle[32], commit[32];
	uint64_t sequence, bundle_bytes;
	unsigned char kind;
	struct arx_guardian_store_metadata directory;
};
enum arx_guardian_v2_material_kind {
	ARX_GUARDIAN_V2_PREVIOUS = 1, ARX_GUARDIAN_V2_CANDIDATE
};
/* Root LAN implementation may copy these bytes only from its SAME consumed
 * actual owner bound to this pending job. No supplied confirmation Boolean/key. */
struct arx_guardian_v2_confirmation_data {
	unsigned char nonce[32], bootstrap[528], result[41];
};

/* Borrow the actual original protected store owner continuously. No client FD,
 * path, runtime provider, arbitrary generation or qualification parameter. */
struct arx_guardian_v2_store *arx_guardian_v2_store_open(
    struct arx_guardian_store_owner *);
/* out NULL before reservation; retains the same actual partial owner after
 * reservation even on failure.0 means fully read-bound OPEN, not native proof. */
int arx_guardian_v2_store_begin(struct arx_guardian_store_owner *,
    struct arx_guardian_v2_store **);
int arx_guardian_v2_selected(struct arx_guardian_v2_store *,
    struct arx_guardian_v2_selection *);
int arx_guardian_v2_current(struct arx_guardian_v2_store *);
/* Actual protected enrollment reread, never reconstruction from current bytes. */
int arx_guardian_v2_enrollment(struct arx_guardian_v2_store *, unsigned char [512]);
/* Original opaque-owner association only, no filesystem/current-map proof. */
int arx_guardian_v2_store_same(struct arx_guardian_v2_store *,
    const struct arx_guardian_store_owner *);
/* One original boot operation, reserved only against the SAME acquired store
 * and root install owner. out NULL before reservation; after reservation the
 * actual handle is retained even on failure. No parsed/client epoch or proof.
 * These operations are storage/selection only, never boot/forwarding admission. */
int arx_guardian_v2_boot_begin(struct arx_guardian_v2_store *,
    struct arx_guardian_install_owner *, struct arx_guardian_v2_boot **);
int arx_guardian_v2_boot_selected(const struct arx_guardian_v2_boot *,
    struct arx_guardian_v2_selection *);
const struct arx_guardian_v2_material *arx_guardian_v2_boot_material(
    const struct arx_guardian_v2_boot *);
/* P selects previous immediately; recover requires actual original load,
 * state-clear and current readback before publishing RF. No new timer/challenge.
 * checkpoint requires that same actual load, then publishes a distinct B with
 * actual root entropy epoch and unchanged sequence/selected historical record.
 * Each mutator is one-use; uncertainty retains its original owner and refs. */
int arx_guardian_v2_boot_recover(struct arx_guardian_v2_boot *);
int arx_guardian_v2_boot_checkpoint(struct arx_guardian_v2_boot *);
/* Concrete root-owned source boundaries, not callbacks or supplied Booleans.
 * loaded_current corroborates actual child/map/material WITHOUT consulting a
 * stale selector expectation during this owner's known rename/verify window.
 * entropy may only fill32 bytes from the same actual original root owner. */
int arx_guardian_install_boot_store_current(struct arx_guardian_install_owner *,
    struct arx_guardian_v2_store *);
int arx_guardian_install_boot_loaded_current(struct arx_guardian_install_owner *,
    struct arx_guardian_v2_store *, const struct arx_guardian_v2_material *);
int arx_guardian_install_boot_entropy(struct arx_guardian_install_owner *,
    struct arx_guardian_v2_store *, unsigned char [32]);
/* Distinct shutdown predicate: every actual child/map/material borrow retired.
 * Never substitutes the clean-mapped retention predicate or closes root borrow. */
int arx_guardian_install_store_retired(struct arx_guardian_install_owner *,
    struct arx_guardian_v2_store *);
int arx_guardian_v2_store_release(struct arx_guardian_v2_store *,
    struct arx_guardian_install_owner *);
/* Read-only private principal/key/request lookup:1 exact retained registration,
 *0 known absent,-1 conflict/unknown. Never creates a replacement transaction. */
int arx_guardian_v2_lookup(struct arx_guardian_v2_store *,
    const struct arx_guardian_v2_apply_binding *, struct arx_guardian_v2_selection *);
const struct arx_guardian_v2_pending *arx_guardian_v2_pending_prepare(
    struct arx_guardian_v2_store *, const struct arx_guardian_compiler_attempt *,
    const struct arx_guardian_v2_apply_binding *);
int arx_guardian_v2_pending_publish(const struct arx_guardian_v2_pending *);
int arx_guardian_v2_pending_selected(const struct arx_guardian_v2_pending *,
    struct arx_guardian_v2_selection *);
int arx_guardian_v2_pending_binding(const struct arx_guardian_v2_pending *,
    struct arx_guardian_v2_apply_binding *);

/* Fixed selected/previous/candidate material only, privately constructed by
 * actual protected read/copy/hash/durability. No imported FD or bytes factory. */
const struct arx_guardian_v2_material *arx_guardian_v2_selected_material(
    struct arx_guardian_v2_store *);
const struct arx_guardian_v2_material *arx_guardian_v2_pending_material(
    const struct arx_guardian_v2_pending *, enum arx_guardian_v2_material_kind);
int arx_guardian_v2_material_current(const struct arx_guardian_v2_material *);
/* Borrowed read-only complete PF input for sole fixed loader in SAME lifetime.
 * Caller never closes, imports or serializes it; material retains its ownership. */
int arx_guardian_v2_material_input(const struct arx_guardian_v2_material *);
size_t arx_guardian_v2_material_size(const struct arx_guardian_v2_material *);
ssize_t arx_guardian_v2_material_read(const struct arx_guardian_v2_material *,
    unsigned char *, size_t, size_t);
/* Root proves all actual loader/map borrows retired before this one close.
 * Selected successor material remains live. Failed closes never reset/retry. */
int arx_guardian_install_material_retired(struct arx_guardian_install_owner *,
    const struct arx_guardian_v2_material *);
int arx_guardian_v2_material_retire(const struct arx_guardian_v2_material *,
    struct arx_guardian_install_owner *);

/* Dedicated exact result branches. Root invokes only after actual CF/RF
 * installation/confirmation/recovery checks, never from parsed/client outcomes. */
const struct arx_guardian_v2_terminal *arx_guardian_v2_confirm_prepare(
    const struct arx_guardian_v2_pending *, struct arx_guardian_lan_owner *);
const struct arx_guardian_v2_terminal *arx_guardian_v2_recover_prepare(
    const struct arx_guardian_v2_pending *, const unsigned char [32]);
int arx_guardian_v2_terminal_file_sync(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_publish(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_directory_sync(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_verify(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_finish(const struct arx_guardian_v2_terminal *,
    struct arx_guardian_install_owner *);

/* Root-owned actual predicates, not callback registration or stored proofs. */
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *,
    const struct arx_guardian_v2_pending *, struct arx_guardian_v2_confirmation_data *);
int arx_guardian_install_retention_current(struct arx_guardian_install_owner *,
    struct arx_guardian_v2_store *);
/* Calls that concrete same-owner predicate before/after checks/removals, uses
 * actual arx_guardian_clock directly, preserves unknown/refs/replay and >=24h. */
int arx_guardian_v2_retire_eligible(struct arx_guardian_v2_store *,
    struct arx_guardian_install_owner *);
#endif
