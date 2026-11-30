/* SPDX-License-Identifier: BSD-3-Clause */
/* Individually intercepted OS boundaries: production protected reads and
 * lineage resolution run unchanged. No real file, socket or process fixture. */
#include "../pending.h"
#include "../store-platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
	fprintf(stderr, "pending recovery fake boundary failed at line %d\n", __LINE__); \
	exit(1); } } while (0)

static const char old_profile[] = "openbsd-7.9-routed-static-filter-v1";
static const char candidate_profile[] = "openbsd-7.9-routed-static-publication-v1";
static struct {
	struct arx_guardian_store_metadata directory, file[2];
	unsigned char record[2][368];
	int calls, fail, mutate, inode_mutate, opens, closes, short_slot;
	char trace[128];
} fake;

static int call(char operation)
{
	CHECK(fake.calls < (int)sizeof(fake.trace) - 1);
	fake.trace[fake.calls++] = operation;
	fake.trace[fake.calls] = '\0';
	return fake.fail && fake.calls == fake.fail ? -1 : 0;
}

static void mutate(struct arx_guardian_store_metadata *info)
{
	if (fake.calls == fake.mutate) info->ctime_nanoseconds++;
	if (fake.calls == fake.inode_mutate) info->inode += 1000;
}

int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *info)
{
	CHECK(fd >= 10 && fd <= 12);
	if (call(fd == 10 ? 'D' : 'F')) return -1;
	*info = fd == 10 ? fake.directory : fake.file[fd - 11];
	mutate(info);
	return 0;
}
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot slot,
    struct arx_guardian_store_metadata *info)
{
	CHECK(fd == 10 && (slot == 1 || slot == 2));
	if (call('N')) return -1;
	*info = fake.file[slot - 1]; mutate(info);
	return 0;
}
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot slot)
{
	CHECK(fd == 10 && (slot == 1 || slot == 2));
	if (call('O')) return -1;
	fake.opens++;
	return 10 + slot;
}
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{
	CHECK((fd == 11 || fd == 12) && count == 368);
	if (call('R')) return -1;
	memcpy(bytes, fake.record[fd - 11], 368);
	return fake.short_slot == fd - 10 ? 367 : 368;
}
int arx_guardian_store_close(int fd)
{
	CHECK(fd == 11 || fd == 12);
	fake.closes++;
	return call('C');
}

static void field(unsigned char *record, size_t offset, unsigned char literal)
{ memset(record + offset, literal, 32); }

/* Literal offsets/values were frozen before production implementation. No
 * product encoder, computed expected sequence step or parser is reused. */
static void records(int candidate)
{
	unsigned char *armed = fake.record[0], *head = fake.record[1];
	memcpy(armed, "ARXAR01\n", 8);
	field(armed, 8, 0x11); armed[47] = 42; field(armed, 48, 0x22);
	field(armed, 80, 0x44); field(armed, 112, 0x66); field(armed, 144, 0x77);
	field(armed, 176, 0x88); field(armed, 208, 0x99);
	memcpy(armed + 240, candidate_profile, sizeof(candidate_profile));
	field(armed, 304, 0xaa); field(armed, 336, 0x55);
	memcpy(head, "ARXCF01\n", 8); field(head, 8, 0x11);
	if (candidate) {
		head[47] = 43; field(head, 48, 0x22); field(head, 80, 0x44);
		field(head, 112, 0x66); field(head, 144, 0x77);
		field(head, 176, 0x88); field(head, 208, 0x99);
		memcpy(head + 240, candidate_profile, sizeof(candidate_profile));
		field(head, 304, 0xaa); field(head, 336, 0x55);
	} else {
		head[47] = 41; field(head, 48, 0x33); field(head, 80, 0x01);
		field(head, 112, 0x02); field(head, 144, 0x03);
		field(head, 176, 0x66); field(head, 208, 0x77);
		memcpy(head + 240, old_profile, sizeof(old_profile));
		field(head, 304, 0x04); field(head, 336, 0x44);
	}
}

static struct arx_guardian_pending setup(int candidate)
{
	struct arx_guardian_pending owner = {10, -1, ARX_GUARDIAN_PENDING_NEW};
	memset(&fake, 0, sizeof(fake));
	fake.directory.kind = ARX_GUARDIAN_STORE_DIRECTORY;
	fake.directory.mode = 0700; fake.directory.device = 1; fake.directory.inode = 2;
	fake.directory.links = 2;
	for (int i = 0; i < 2; i++) {
		fake.file[i].kind = ARX_GUARDIAN_STORE_REGULAR;
		fake.file[i].mode = 0600; fake.file[i].device = 1; fake.file[i].inode = (uint64_t)(3 + i);
		fake.file[i].links = 1; fake.file[i].size = 368;
	}
	records(candidate);
	return owner;
}

static void empty(const struct arx_guardian_recovery_intent *intent)
{
	unsigned char zero[sizeof(*intent)] = {0};
	CHECK(!memcmp(intent, zero, sizeof(*intent)));
}

static void no_replay(struct arx_guardian_pending *owner)
{
	struct arx_guardian_recovery_intent intent;
	int calls = fake.calls, descriptor = owner->unresolved_file;
	memset(&intent, 0xa5, sizeof(intent));
	CHECK(arx_guardian_pending_read(owner, &intent) == -1);
	empty(&intent);
	CHECK(fake.calls == calls && owner->unresolved_file == descriptor);
}

static void rejected(struct arx_guardian_pending *owner)
{
	struct arx_guardian_recovery_intent intent;
	memset(&intent, 0xa5, sizeof(intent));
	CHECK(arx_guardian_pending_read(owner, &intent) == -1);
	empty(&intent); CHECK(owner->phase == ARX_GUARDIAN_PENDING_UNSAFE);
	no_replay(owner);
}

static void admitted_literals(void)
{
	struct arx_guardian_pending owner;
	struct arx_guardian_recovery_intent intent;
	for (int candidate = 0; candidate < 2; candidate++) {
		owner = setup(candidate);
		CHECK(arx_guardian_pending_read(&owner, &intent) == 0);
		CHECK(!strcmp(fake.trace, "DNOFRFCNNOFRFCND"));
		CHECK(fake.opens == 2 && fake.closes == 2 && owner.unresolved_file == -1);
		CHECK(owner.phase == ARX_GUARDIAN_PENDING_SELECTED);
		CHECK(intent.choice == (candidate ? ARX_GUARDIAN_RECOVERY_CANDIDATE : ARX_GUARDIAN_RECOVERY_PREVIOUS));
		CHECK(intent.persisted_sequence == (uint64_t)(candidate ? 43 : 41));
		for (size_t i = 0; i < 32; i++) {
			CHECK(intent.persisted_epoch[i] == 0x11 && intent.journal_job[i] == 0x22);
			CHECK(intent.confirmed_commit[i] == (candidate ? 0x55 : 0x44));
			CHECK(intent.policy_revision[i] == (candidate ? 0x88 : 0x66));
			CHECK(intent.bundle_digest[i] == (candidate ? 0x99 : 0x77));
		}
		CHECK(!strcmp(intent.compiler_profile, candidate ? candidate_profile : old_profile));
		no_replay(&owner);
	}
	owner = setup(1); fake.record[0][9] = fake.record[1][9] = 0;
	CHECK(arx_guardian_pending_read(&owner, &intent) == 0); /* Individual zero bytes are valid. */
	for (int candidate = 0; candidate < 2; candidate++) {
		owner = setup(candidate);
		/* Independent carry vector: old255 / armed256 / candidate257. */
		fake.record[0][46] = 1; fake.record[0][47] = 0;
		fake.record[1][46] = candidate ? 1 : 0;
		fake.record[1][47] = candidate ? 1 : 255;
		CHECK(arx_guardian_pending_read(&owner, &intent) == 0);
		CHECK(intent.persisted_sequence == (uint64_t)(candidate ? 257 : 255));
		CHECK(intent.choice == (candidate ? ARX_GUARDIAN_RECOVERY_CANDIDATE : ARX_GUARDIAN_RECOVERY_PREVIOUS));
	}
}

static void refusals_and_io(void)
{
	struct arx_guardian_pending owner = setup(0);
	struct arx_guardian_recovery_intent intent;
	memset(&intent, 0xa5, sizeof(intent));
	CHECK(arx_guardian_boot_pending(&owner, &intent) == -1); empty(&intent);
	CHECK(!fake.calls && owner.phase == ARX_GUARDIAN_PENDING_NEW);
	CHECK(arx_guardian_pending_read(NULL, &intent) == -1); empty(&intent);
	CHECK(arx_guardian_pending_read(&owner, NULL) == -1 && !fake.calls);
	owner.store = 2; CHECK(arx_guardian_pending_read(&owner, &intent) == -1 && !fake.calls);
	CHECK(arx_guardian_pending_read(&owner, &intent) == -1 && !fake.calls);
	CHECK(owner.phase == ARX_GUARDIAN_PENDING_NEW);
	owner = setup(0); owner.unresolved_file = 99;
	CHECK(arx_guardian_pending_read(&owner, &intent) == -1 && !fake.calls);
	for (int failure = 1; failure <= 16; failure++) {
		owner = setup(1); fake.fail = failure; rejected(&owner);
		if (failure == 7) CHECK(owner.unresolved_file == 11);
		if (failure == 14) CHECK(owner.unresolved_file == 12);
	}
	static const int drift[] = {4, 6, 8, 11, 13, 15, 16};
	for (size_t i = 0; i < sizeof(drift) / sizeof(drift[0]); i++) {
		owner = setup(1); fake.mutate = drift[i]; rejected(&owner);
	}
	static const int substituted_inode[] = {4, 8, 11, 15};
	for (size_t i = 0; i < sizeof(substituted_inode) / sizeof(substituted_inode[0]); i++) {
		owner = setup(1); fake.inode_mutate = substituted_inode[i]; rejected(&owner);
	}
	for (int slot = 1; slot <= 2; slot++) {
		owner = setup(1); fake.short_slot = slot; rejected(&owner);
	}
	for (int change = 0; change < 4; change++) {
		owner = setup(1);
		if (change == 0) fake.directory.kind = ARX_GUARDIAN_STORE_REGULAR;
		if (change == 1) fake.directory.owner = 1;
		if (change == 2) fake.directory.group = 1;
		if (change == 3) fake.directory.mode = 0755;
		rejected(&owner); CHECK(!fake.opens);
	}
	for (int slot = 0; slot < 2; slot++) for (int change = 0; change < 7; change++) {
		owner = setup(1);
		if (change == 0) fake.file[slot].kind = ARX_GUARDIAN_STORE_OTHER;
		if (change == 1) fake.file[slot].owner = 1;
		if (change == 2) fake.file[slot].group = 1;
		if (change == 3) fake.file[slot].mode = 0640;
		if (change == 4) fake.file[slot].links = 2;
		if (change == 5) fake.file[slot].size = 367;
		if (change == 6) fake.file[slot].size = 369;
		rejected(&owner); CHECK(fake.opens == slot);
	}
}

static void record_and_lineage_failures(void)
{
	struct arx_guardian_pending owner;
	static const size_t identities[] = {8, 48, 80, 112, 144, 176, 208, 304, 336};
	for (int slot = 0; slot < 2; slot++) {
		for (size_t i = 0; i < sizeof(identities) / sizeof(identities[0]); i++) {
			owner = setup(1); memset(fake.record[slot] + identities[i], 0, 32); rejected(&owner);
		}
		for (int malformed = 0; malformed < 5; malformed++) {
			owner = setup(1);
			if (malformed == 0) fake.record[slot][6] = '2';
			if (malformed == 1) memset(fake.record[slot] + 240, 0, 64);
			if (malformed == 2) memset(fake.record[slot] + 240, 'a', 64);
			if (malformed == 3) fake.record[slot][240] = 'A';
			if (malformed == 4) fake.record[slot][241] = 0;
			rejected(&owner);
		}
	}
	static const size_t current_fields[] = {8, 48, 80, 112, 144, 176, 208, 240, 304, 336};
	for (size_t i = 0; i < sizeof(current_fields) / sizeof(current_fields[0]); i++) {
		owner = setup(1); fake.record[1][current_fields[i]] ^= 1; rejected(&owner);
	}
	static const unsigned char wrong_sequences[] = {0, 40, 42, 44, 255};
	for (size_t i = 0; i < sizeof(wrong_sequences); i++) {
		owner = setup(1); fake.record[1][47] = wrong_sequences[i]; rejected(&owner);
	}
	owner = setup(1); memset(fake.record[0] + 40, 0, 8); rejected(&owner);
	owner = setup(1); memset(fake.record[0] + 40, 0xff, 8); rejected(&owner);
	owner = setup(1); field(fake.record[0], 336, 0x44); rejected(&owner);
	owner = setup(0); field(fake.record[1], 48, 0x22); rejected(&owner);
	owner = setup(0); field(fake.record[1], 336, 0x55); rejected(&owner);
	owner = setup(0); field(fake.record[1], 176, 0x88); rejected(&owner);
	owner = setup(0); field(fake.record[1], 208, 0x99); rejected(&owner);
	owner = setup(0); fake.record[1][47] = 44; rejected(&owner);
}

static void recovered_tag_literals(void)
{
 struct arx_guardian_pending owner;
 struct arx_guardian_recovery_intent intent;
 /* Independent recovered literal43, new commitbb; failed candidate88/99 and
  * original job22/requestaa stay in the terminal bytes, active policy66/77. */
 for (int change = -1; change < 20; change++) {
  owner = setup(1); memcpy(fake.record[1], "ARXRF01\n", 8); field(fake.record[1],336,0xbb);
  static const size_t mismatch[] = {8,48,80,112,144,176,208,240,304};
  if (change >= 0 && change < 9) fake.record[1][mismatch[change]] ^= 1;
  if (change == 9) fake.record[1][47] = 0;
  if (change == 10) fake.record[1][47] = 42;
  if (change == 11) memset(fake.record[1] + 336,0,32);
  if (change == 12) field(fake.record[1],336,0x44);
  if (change == 13) field(fake.record[1],336,0x55);
  if (change == 14) memcpy(fake.record[0],"ARXRF01\n",8);
  if (change == 15) fake.record[1][6] = '2';
  if (change == 16) memset(fake.record[0] + 40,0xff,8);
  if (change == 17) memset(fake.record[0] + 40,0,8);
  if (change == 18) fake.record[1][47] = 41; /* No PREVIOUS fallback. */
  if (change == 19) field(fake.record[1],48,0x33);
  if (change >= 0) { rejected(&owner); continue; }
  CHECK(arx_guardian_pending_read(&owner,&intent) == 0);
  CHECK(intent.choice == ARX_GUARDIAN_RECOVERY_RECOVERED && intent.persisted_sequence == 43);
  for (int i = 0; i < 32; i++) {
   CHECK(intent.confirmed_commit[i] == 0xbb && intent.policy_revision[i] == 0x66 && intent.bundle_digest[i] == 0x77);
   CHECK(intent.journal_job[i] == 0x22);
   CHECK(fake.record[1][176+i] == 0x88 && fake.record[1][208+i] == 0x99);
  }
  no_replay(&owner);
 }
}

int main(void)
{
	admitted_literals(); refusals_and_io(); record_and_lineage_failures(); recovered_tag_literals();
	puts("pending recovery fake-boundary checks passed; no native authority");
	return 0;
}
