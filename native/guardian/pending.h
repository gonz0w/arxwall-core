/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_PENDING_H
#define ARX_GUARDIAN_PENDING_H
#include <stdint.h>

#define ARX_GUARDIAN_RECORD_BYTES 368
enum arx_guardian_pending_phase {
	ARX_GUARDIAN_PENDING_NEW = 0,
	ARX_GUARDIAN_PENDING_UNSAFE,
	ARX_GUARDIAN_PENDING_SELECTED
};
struct arx_guardian_pending {
	/* Private qualified store capability, never accepted from Core/client/argv.
	 * Caller retains store ownership and must already prove safe ancestry,
	 * exclusive lifetime, publication semantics and reset/controller fencing. */
	int store;
	/* Initialize to -1. A failed close retains this uncertain descriptor. */
	int unresolved_file;
	enum arx_guardian_pending_phase phase;
};
enum arx_guardian_recovery_choice {
	ARX_GUARDIAN_RECOVERY_NONE = 0,
	ARX_GUARDIAN_RECOVERY_PREVIOUS,
	ARX_GUARDIAN_RECOVERY_CANDIDATE,
	ARX_GUARDIAN_RECOVERY_INITIAL,
	ARX_GUARDIAN_RECOVERY_RECOVERED
};
/* Recovery intent only: neither current-owner proof, installed PF observation,
 * forwarding permission nor confirmation success. No epoch/lease is minted. */
struct arx_guardian_recovery_intent {
	enum arx_guardian_recovery_choice choice;
	uint64_t persisted_sequence;
	/* journal_job is zero only for INITIAL: no armed runtime job exists. */
	unsigned char persisted_epoch[32], journal_job[32], confirmed_commit[32];
	unsigned char policy_revision[32], bundle_digest[32];
	char compiler_profile[64];
};
int arx_guardian_pending_read(struct arx_guardian_pending *,
    struct arx_guardian_recovery_intent *);
/* Production boot composition remains behind the same closed installed gate. */
int arx_guardian_boot_pending(struct arx_guardian_pending *,
    struct arx_guardian_recovery_intent *);
#endif
