/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_RECORDS_PRIVATE_H
#define ARX_GUARDIAN_RECORDS_PRIVATE_H
#include "pending.h"
#include "store-platform.h"
#include "watchdog.h"
/* Process-private protected record helpers. These are parsed stored bytes,
 * never an authority issuer, a client DTO or an installed-policy observation. */
struct arx_guardian_record {
	uint64_t sequence;
	/* Strict disjoint authority tag. Parsed intent, never recovery proof. */
	int recovered;
	unsigned char epoch[32], job[32], previous_commit[32];
	unsigned char previous_revision[32], previous_bundle[32];
	unsigned char candidate_revision[32], candidate_bundle[32];
	unsigned char request[32], final_commit[32];
	char profile[64];
};
int arx_guardian_record_decode(const unsigned char *, int, struct arx_guardian_record *);
int arx_guardian_record_initial(const struct arx_guardian_record *);
int arx_guardian_record_read(struct arx_guardian_pending *, enum arx_guardian_store_slot,
    struct arx_guardian_record *, unsigned char *, struct arx_guardian_watchdog *);
enum arx_guardian_recovery_choice arx_guardian_records_pair(struct arx_guardian_pending *,
    struct arx_guardian_record *, struct arx_guardian_record *, unsigned char *, unsigned char *,
    struct arx_guardian_watchdog *);
#endif
