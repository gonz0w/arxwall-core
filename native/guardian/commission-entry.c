/* SPDX-License-Identifier: BSD-3-Clause */
#include "initial.h"
#include "commission-v2.h"
#include "admission.h"
#include "store-platform.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef ssize_t (*input_read)(void *, unsigned char *, size_t);

static ssize_t read_stdin(void *context, unsigned char *bytes, size_t count)
{
	(void)context;
	return arx_guardian_initial_input(bytes, count);
}

static int read_exact(input_read read_input, void *context, unsigned char *bytes, size_t count)
{
	ssize_t n;
	size_t chunk;
	while (count) {
		chunk = count > 4096 ? 4096 : count;
		n = read_input(context, bytes, chunk);
		if (n <= 0 || (size_t)n > chunk) return -1;
		bytes += n;
		count -= (size_t)n;
	}
	return 0;
}
static int nonzero(const unsigned char *bytes)
{
	unsigned char value = 0;
	for (int i = 0; i < 32; i++) value |= bytes[i];
	return value != 0;
}
static uint32_t length(const unsigned char *p)
{ return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static int entry(struct arx_guardian_initial_owner *owner,
    struct arx_guardian_v2_commission_owner *v2, input_read read_input, void *context)
{
	unsigned char prefix[136] = {0}, instance[32] = {0}, header[24], record[368] = {0}, digest[32], extra;
	unsigned char verifier[ARX_GUARDIAN_ADMIN_VERIFIER_BYTES] = {0};
	unsigned char *baseline = NULL;
	size_t count;
	int result = -1, enrolled, version3 = 0;
	/* No stdin read, allocation, hash or path call precedes the actual target/
	 * compiler boundary. Parsed bytes never supply a positive admission value. */
	if (arx_guardian_commission_admission() || owner == NULL ||
	    owner->phase != ARX_GUARDIAN_INITIAL_NEW || owner->file != -1 || owner->close_attempted ||
	    owner->directory.phase != ARX_GUARDIAN_STORE_NEW) return -1;
	for (int i = 0; i < 4; i++) if (owner->directory.descriptors[i] != -1) return -1;
	if (v2 != NULL && arx_guardian_v2_commission_available(v2)) return -1;
	if (read_exact(read_input, context, prefix, sizeof(prefix))) goto fail;
	version3 = !memcmp(prefix, "ARXCI03\n", 8);
	if (version3) {
		if (v2 == NULL) goto fail;
		memcpy(instance, prefix + 8, 32);
		if (!nonzero(instance)) goto fail;
		/* Keep legacy01/02 reads exactly unchanged.03 adds an instance before
		 * their same four lineage fields, so its last commit follows here. */
		memmove(prefix + 8, prefix + 40, 96);
		if (read_exact(read_input, context, prefix + 104, 32)) goto fail;
	}
	enrolled = version3 || !memcmp(prefix, "ARXCI02\n", 8);
	if (!enrolled && memcmp(prefix, "ARXCI01\n", 8)) goto fail;
	for (int i = 0; i < 4; i++) if (!nonzero(prefix + 8 + 32 * i)) goto fail;
	if (enrolled) {
		memcpy(verifier, "ARXAV01\n", 8);
		memcpy(verifier + 8, prefix + 8, 32);
		memcpy(verifier + 40, prefix + 104, 32);
		if (read_exact(read_input, context, verifier + 72, 32) || !nonzero(verifier + 72)) goto fail;
	}
	if (read_exact(read_input, context, header, sizeof(header)) || !(count = arx_guardian_initial_baseline_size(header)) ||
	    count > ARX_GUARDIAN_BASELINE_MAX || (baseline = malloc(count)) == NULL) goto fail;
	memcpy(baseline, header, sizeof(header));
	if (read_exact(read_input, context, baseline + sizeof(header), count - sizeof(header)) ||
	    read_input(context, &extra, 1) != 0) goto fail;
	/* Derive the record rather than accepting an uploaded authority record.
	 * Fixed same-owned compilation/readback/wait still requires real admission. */
	memcpy(record, "ARXCF01\n", 8);
	memcpy(record + 8, prefix + 8, 32);
	memcpy(record + 48, prefix + 40, 32);
	memcpy(record + 80, prefix + 104, 32);
	memcpy(record + 304, prefix + 72, 32);
	memcpy(record + 336, prefix + 104, 32);
	memcpy(record + 240, "openbsd-7.9-routed-static-publish-v1",
	    sizeof("openbsd-7.9-routed-static-publish-v1") - 1);
	if (arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,
	    baseline + 24, length(baseline + 8), digest)) goto fail;
	memcpy(record + 112, digest, 32); memcpy(record + 176, digest, 32);
	if (arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH, baseline, count, digest)) goto fail;
	memcpy(record + 144, digest, 32); memcpy(record + 208, digest, 32);
	result = version3 ? arx_guardian_v2_commission(v2, instance, record, verifier, baseline, count) :
	    enrolled ? arx_guardian_commission_enrolled(owner, record, verifier, baseline, count) :
	    arx_guardian_commission_initial(owner, record, baseline, count);
	if (result) {
		if (version3) v2->phase = ARX_GUARDIAN_V2_COMMISSION_UNSAFE;
		else owner->phase = ARX_GUARDIAN_INITIAL_UNSAFE;
	}
	free(baseline);
	return result;
fail:
	if (v2 != NULL && (version3 || !memcmp(prefix, "ARXCI03\n", 8)))
		v2->phase = ARX_GUARDIAN_V2_COMMISSION_UNSAFE;
	else owner->phase = ARX_GUARDIAN_INITIAL_UNSAFE;
	free(baseline);
	return -1;
}
int arx_guardian_commission_entry(struct arx_guardian_initial_owner *owner)
{ return entry(owner, NULL, read_stdin, NULL); }
int arx_guardian_commission_entry_v2(struct arx_guardian_initial_owner *owner,
    struct arx_guardian_v2_commission_owner *v2)
{ return v2 == NULL ? -1 : entry(owner, v2, read_stdin, NULL); }

#ifdef ARX_COMMISSION_SEALED
#include "commission-owned.h"
int arx_guardian_commission_owned_entry(struct arx_guardian_initial_owner *owner,
    struct arx_guardian_v2_commission_owner *v2)
{
	return entry(owner, v2, arx_guardian_commission_owned_read, NULL);
}
#endif
