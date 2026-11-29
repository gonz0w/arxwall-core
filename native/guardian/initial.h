/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_INITIAL_H
#define ARX_GUARDIAN_INITIAL_H
#include "store-open.h"
#include <stddef.h>
enum arx_guardian_initial_phase { ARX_GUARDIAN_INITIAL_NEW = 0,
	ARX_GUARDIAN_INITIAL_UNSAFE, ARX_GUARDIAN_INITIAL_STORAGE_PREPARED };
struct arx_guardian_initial_owner {
	struct arx_guardian_store_owner directory;
	/* Initialize -1/0. A failed close retains file and its attempted flag. */
	int file, close_attempted;
	enum arx_guardian_initial_phase phase;
};
/* Fixed initial placement, not a fresh-target issuer. The unchanged-closed
 * commissioning gate must first bind the original offline target and same-owned
 * fixed compiler handoff; supplied bytes/FDs/empty paths cannot establish that.
 * STORAGE_PREPARED is not commissioned, installed PF or forwarding authority. */
int arx_guardian_commission_initial(struct arx_guardian_initial_owner *,
    const unsigned char *, const unsigned char *, size_t);
/* Verifier-only v2 placement; baseline then bound verifier are both durable
 * before authority. Legacy v1 never supplies administrator enrollment. */
#define ARX_GUARDIAN_ADMIN_VERIFIER_BYTES 104
int arx_guardian_commission_enrolled(struct arx_guardian_initial_owner *,
    const unsigned char *, const unsigned char *, const unsigned char *, size_t);
/* Structural fixed-frame size only, never a trusted compiler/target issuer. */
size_t arx_guardian_initial_baseline_size(const unsigned char *);
/* Fixed stdin ABI behind the same closed original-target/compiler boundary. */
int arx_guardian_commission_entry(struct arx_guardian_initial_owner *);
struct arx_guardian_v2_commission_owner;
/* Same fixed executable dispatch, with both original owners retained by main.
 * Legacy01/02 remain V1; only explicit03 selects the new V2 storage body. */
int arx_guardian_commission_entry_v2(struct arx_guardian_initial_owner *,
    struct arx_guardian_v2_commission_owner *);
#endif
