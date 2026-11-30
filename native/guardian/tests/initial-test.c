/* SPDX-License-Identifier: BSD-3-Clause */
/* Reads retained public synthetic compiler literals only. Every target/path/
 * filesystem/hash boundary is intercepted; no product filesystem is accessed. */
#include "../initial.h"
#include "../admission.h"
#include "../store-platform.h"
#include "../commission-v2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "initial boundary failed at line %d\n", __LINE__); exit(1); } } while (0)
#ifndef ARX_TEST_V2_DISPATCH
/* Legacy-only entry must never invoke a V2 writer or memory predicate. */
int arx_guardian_v2_commission_available(const struct arx_guardian_v2_commission_owner *o)
{(void)o;CHECK(0);return -1;}
int arx_guardian_v2_commission(struct arx_guardian_v2_commission_owner *o,
 const unsigned char i[32],const unsigned char r[368],const unsigned char v[104],const unsigned char *b,size_t n)
{(void)o;(void)i;(void)r;(void)v;(void)b;(void)n;CHECK(0);return -1;}
#endif
static unsigned char baseline[12000], record[368], verifier[104];
static size_t baseline_size;
static struct {
 struct arx_guardian_store_metadata info[7];
 unsigned char bytes[3][12000];
 int calls, fail, opened[7], closes[7], present[6], low_slot, low_fd;
 int short_write, short_read, corrupt_read, drift, bad_inode, appear;
 unsigned char input[12256];
 size_t input_size, input_offset, input_limit;
 unsigned int fail_closes;
 char trace[256];
} fake;
static int call(char c)
{
 CHECK(fake.calls < 255); fake.trace[fake.calls++] = c; fake.trace[fake.calls] = 0;
 return fake.calls == fake.fail ? -1 : 0;
}
static int tag(int fd)
{
 if (fake.low_slot >= 0 && fake.opened[fake.low_slot] && fd == fake.low_fd) return fake.low_slot;
 CHECK(fd >= 10 && fd <= 16 && fake.opened[fd - 10]); return fd - 10;
}
static int obtain(int i)
{ CHECK(!fake.opened[i]); fake.opened[i] = 1; return fake.low_slot == i ? fake.low_fd : i + 10; }
int arx_guardian_path_root(void)
{ if (call('R')) return -1; return obtain(0); }
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot slot, struct arx_guardian_store_metadata *info)
{ CHECK(tag(fd) == (int)slot - 1); if (call('N')) return -1; *info = fake.info[slot]; return 0; }
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot slot)
{ CHECK(tag(fd) == (int)slot - 1); if (call('O')) return -1; return obtain(slot); }
int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *info)
{
 int i = tag(fd); if (call(i < 4 ? 'S' : 'F')) return -1;
 *info = fake.info[i]; if (fake.drift == fake.calls) info->ctime_nanoseconds++;
 return 0;
}
static int file_tag(enum arx_guardian_store_slot slot)
{ CHECK(slot == ARX_GUARDIAN_AUTHORITY_RECORD || slot == ARX_GUARDIAN_INITIAL_BASELINE || slot == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER); return slot == ARX_GUARDIAN_AUTHORITY_RECORD ? 4 : slot == ARX_GUARDIAN_INITIAL_BASELINE ? 5 : 6; }
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot slot, struct arx_guardian_store_metadata *info)
{
 int i = file_tag(slot); CHECK(tag(fd) == 3);
 if (call('n')) return -1; *info = fake.info[i];
 if (fake.bad_inode == fake.calls) info->inode++;
 return 0;
}
int arx_guardian_initial_absent(int fd, enum arx_guardian_store_slot slot)
{
 CHECK(tag(fd) == 3 && slot >= 1 && slot <= 5);
 if (call('a')) return -1;
 if (fake.appear == fake.calls) return 0;
 return !fake.present[slot];
}
int arx_guardian_initial_open(int fd, enum arx_guardian_store_slot slot)
{
 int i = file_tag(slot); CHECK(tag(fd) == 3);
 if (call('o') || fake.present[slot]) return -1;
 fake.present[slot] = 1; fake.info[3].size++; fake.info[3].ctime_nanoseconds++;
 return obtain(i);
}
ssize_t arx_guardian_initial_write(int fd, const unsigned char *bytes, size_t count)
{
 int i = tag(fd); CHECK(i >= 4 && count <= 12000); if (call('W')) return -1;
 if (fake.short_write == 1 || fake.short_write == i) count--;
 memcpy(fake.bytes[i - 4], bytes, count); fake.info[i].size = count; fake.info[i].ctime_nanoseconds++;
 return (ssize_t)count;
}
ssize_t arx_guardian_initial_read(int fd, unsigned char *bytes, size_t count, size_t offset)
{
 int i = tag(fd); CHECK(i >= 4 && count <= 4096 && offset + count <= fake.info[i].size);
 if (call('B')) return -1;
 memcpy(bytes, fake.bytes[i - 4] + offset, count);
 if (fake.corrupt_read == 1 || fake.corrupt_read == i) bytes[0] ^= 1;
 return fake.short_read == 1 || fake.short_read == i ? (ssize_t)count - 1 : (ssize_t)count;
}
int arx_guardian_commit_file_sync(int fd)
{ CHECK(tag(fd) >= 4); return call('Y'); }
int arx_guardian_commit_directory_sync(int fd)
{ CHECK(tag(fd) == 3); return call('Z'); }
int arx_guardian_store_close(int fd)
{
 int i = tag(fd), failed; CHECK(!fake.closes[i]); fake.closes[i]++;
 failed = call('C'); return failed || (fake.fail_closes & (1U << i)) ? -1 : 0;
}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash kind,
 const unsigned char *bytes, size_t count, unsigned char *digest)
{
 /* Independent Python/hashlib literals, not product-generated expectations.
  * The native SHA256 adapter remains separately unqualified. */
 if (call('h')) return -1;
 if (kind == ARX_GUARDIAN_INITIAL_POLICY_HASH) {
  size_t n = ((size_t)baseline[8] << 24) | ((size_t)baseline[9] << 16) | ((size_t)baseline[10] << 8) | baseline[11];
  if (count != n || memcmp(bytes, baseline + 24, n)) return -1;
  memcpy(digest, record + 176, 32); return 0;
 }
 if (kind != ARX_GUARDIAN_INITIAL_BUNDLE_HASH || count != baseline_size || memcmp(bytes, baseline, count)) return -1;
 memcpy(digest, record + 208, 32); return 0;
}
ssize_t arx_guardian_initial_input(unsigned char *bytes, size_t count)
{
 size_t n = fake.input_size - fake.input_offset;
 CHECK(count && count <= 4096);
 if (call('I')) return -1;
 if (n > count) n = count;
 if (fake.input_limit && n > fake.input_limit) n = fake.input_limit;
 memcpy(bytes, fake.input + fake.input_offset, n); fake.input_offset += n;
 return (ssize_t)n;
}
/* Unused pending-reader boundaries must never be called by commissioning. */
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot slot)
{ (void)fd; (void)slot; CHECK(0); return -1; }
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{ (void)fd; (void)bytes; (void)count; CHECK(0); return -1; }
static struct arx_guardian_initial_owner setup(void)
{
 struct arx_guardian_initial_owner owner = {{{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW}, -1, 0, ARX_GUARDIAN_INITIAL_NEW};
 memset(&fake, 0, sizeof(fake)); fake.low_slot = -1; fake.low_fd = 2;
 for (int i = 0; i < 7; i++) {
  fake.info[i].kind = i < 4 ? ARX_GUARDIAN_STORE_DIRECTORY : ARX_GUARDIAN_STORE_REGULAR;
  fake.info[i].mode = i == 3 ? 0700 : i < 4 ? 0755 : 0600;
  fake.info[i].device = 1; fake.info[i].inode = (uint64_t)i + 20; fake.info[i].links = i < 4 ? 2 : 1;
 }
 return owner;
}
static void all_closed_or_retained(void)
{ for (int i = 0; i < 7; i++) CHECK(fake.opened[i] == fake.closes[i]); }
static void spent(struct arx_guardian_initial_owner *owner)
{ int calls = fake.calls; CHECK(arx_guardian_commission_initial(owner, record, baseline, baseline_size) == -1); CHECK(fake.calls == calls); }
static void rejected(struct arx_guardian_initial_owner *owner, const unsigned char *r, const unsigned char *b, size_t n)
{
 CHECK(arx_guardian_commission_initial(owner, r, b, n) == -1);
 CHECK(owner->phase == ARX_GUARDIAN_INITIAL_UNSAFE); all_closed_or_retained(); spent(owner);
}
static size_t literal(const char *path, unsigned char *bytes, size_t cap)
{
 FILE *f = fopen(path, "rb"); size_t n; CHECK(f != NULL);
 n = fread(bytes, 1, cap, f); CHECK(!ferror(f) && fgetc(f) == EOF && !fclose(f)); return n;
}
static struct arx_guardian_initial_owner entry_setup(void)
{
 struct arx_guardian_initial_owner owner = setup();
 memcpy(fake.input, "ARXCI01\n", 8);
 memset(fake.input + 8, 0x11, 32); memset(fake.input + 40, 0x33, 32);
 memset(fake.input + 72, 0x04, 32); memset(fake.input + 104, 0x44, 32);
 memcpy(fake.input + 136, baseline, baseline_size); fake.input_size = 136 + baseline_size;
 return owner;
}
static void entry_cases(void)
{
 struct arx_guardian_initial_owner owner = entry_setup();
 int calls;
 if (arx_guardian_commission_admission()) {
  CHECK(arx_guardian_commission_entry(&owner) == -1 && !fake.calls);
  CHECK(owner.phase == ARX_GUARDIAN_INITIAL_NEW); return;
 }
 CHECK(arx_guardian_commission_entry(&owner) == 0);
 CHECK(!strcmp(fake.trace, "IIIIIIhhhhRSNOSNOSNOSSNSNSNSCCCSaaaaaoFWFBBBYFCnZaaoFWFBYFCnZaananSC"));
 CHECK(owner.phase == ARX_GUARDIAN_INITIAL_STORAGE_PREPARED && fake.input_offset == fake.input_size);
 CHECK(!memcmp(fake.bytes[0], record, 368) && !memcmp(fake.bytes[1], baseline, baseline_size));
 all_closed_or_retained(); calls = fake.calls;
 CHECK(arx_guardian_commission_entry(&owner) == -1 && fake.calls == calls);
 for (int i = 1; i <= 68; i++) {
  owner = entry_setup(); fake.fail = i;
  CHECK(arx_guardian_commission_entry(&owner) == -1 && owner.phase == ARX_GUARDIAN_INITIAL_UNSAFE);
  all_closed_or_retained(); calls = fake.calls;
  CHECK(arx_guardian_commission_entry(&owner) == -1 && fake.calls == calls);
 }
 for (int i = 0; i < 11; i++) {
  owner = entry_setup();
  if (i == 0) fake.input[0] = 'X';
  if (i >= 1 && i <= 4) memset(fake.input + 8 + 32 * (i - 1), 0, 32);
  if (i == 5) fake.input_size = 135;
  if (i == 6) fake.input[136] = 'X';
  if (i == 7) fake.input[144] = 255;
  if (i == 8) fake.input_size--;
  if (i == 9) fake.input[fake.input_size++] = 0;
  if (i == 10) { memcpy(fake.input + fake.input_size, "ARXCI01\n", 8); fake.input_size += 8; }
  CHECK(arx_guardian_commission_entry(&owner) == -1 && owner.phase == ARX_GUARDIAN_INITIAL_UNSAFE);
  CHECK(!fake.opened[0]); calls = fake.calls;
  CHECK(arx_guardian_commission_entry(&owner) == -1 && fake.calls == calls);
 }
 owner = entry_setup(); fake.input_limit = 97;
 CHECK(arx_guardian_commission_entry(&owner) == 0 && owner.phase == ARX_GUARDIAN_INITIAL_STORAGE_PREPARED);
 CHECK(!memcmp(fake.bytes[0], record, 368) && !memcmp(fake.bytes[1], baseline, baseline_size));
 all_closed_or_retained();
}
static struct arx_guardian_initial_owner enrolled_setup(void)
{
 struct arx_guardian_initial_owner owner = setup();
 fake.input_size = literal("internal/policycompiler/testdata/initial-commission-v2.bin", fake.input, sizeof(fake.input));
 CHECK(fake.input_size == 168 + baseline_size); return owner;
}
static void enrolled_cases(void)
{
 struct arx_guardian_initial_owner owner = enrolled_setup();
 unsigned char changed[104];
 int calls;
 if (arx_guardian_commission_admission()) {
  CHECK(arx_guardian_commission_entry(&owner) == -1 && !fake.calls);
  CHECK(arx_guardian_commission_enrolled(&owner, record, verifier, baseline, baseline_size) == -1 && !fake.calls);
  CHECK(owner.phase == ARX_GUARDIAN_INITIAL_NEW); return;
 }
 CHECK(arx_guardian_commission_entry(&owner) == 0);
 CHECK(owner.phase == ARX_GUARDIAN_INITIAL_STORAGE_PREPARED && fake.input_offset == fake.input_size);
 CHECK(!memcmp(fake.bytes[0], record, 368) && !memcmp(fake.bytes[1], baseline, baseline_size) &&
     !memcmp(fake.bytes[2], verifier, 104));
 /* Independent call ordering: complete baseline durability, complete verifier
  * durability, THEN authority creation. No target operation can precede input
  * and structural/hash validation. Every boundary below is intercepted. */
 CHECK(!strcmp(fake.trace, "IIIIIIIhhhhRSNOSNOSNOSSNSNSNSCCCSaaaaaoFWFBBBYFCnZaaoFWFBYFCnZaaoFWFBYFCnZaannnSC"));
 calls = fake.calls; all_closed_or_retained();
 CHECK(arx_guardian_commission_entry(&owner) == -1 && fake.calls == calls);
 for (int i = 1; i <= calls; i++) {
  owner = enrolled_setup(); fake.fail = i;
  CHECK(arx_guardian_commission_entry(&owner) == -1 && owner.phase == ARX_GUARDIAN_INITIAL_UNSAFE);
  all_closed_or_retained(); spent(&owner);
 }
 for (int i = 1; i <= 5; i++) {
  owner = enrolled_setup(); fake.present[i] = 1;
  CHECK(arx_guardian_commission_entry(&owner) == -1);
  CHECK(fake.present[ARX_GUARDIAN_AUTHORITY_RECORD] == (i == ARX_GUARDIAN_AUTHORITY_RECORD));
  all_closed_or_retained();
 }
 for (int i = 0; i < 6; i++) {
  owner = enrolled_setup();
  if (i == 0) fake.input_size = 167;
  if (i == 1) memset(fake.input + 136, 0, 32);
  if (i == 2) fake.input_size--;
  if (i == 3) fake.input[fake.input_size++] = 0;
  if (i == 4) fake.input[168] = 'X';
  if (i == 5) fake.input[175] = 'X';
  CHECK(arx_guardian_commission_entry(&owner) == -1 && !fake.opened[0]);
  all_closed_or_retained(); spent(&owner);
 }
 for (int i = 0; i < 5; i++) {
  owner = setup(); memcpy(changed, verifier, sizeof(changed));
  if (i < 3) changed[i == 0 ? 0 : i == 1 ? 8 : 40] ^= 1;
  else memset(changed + 72, 0, 32);
  CHECK(arx_guardian_commission_enrolled(&owner, record, i == 4 ? NULL : changed, baseline, baseline_size) == -1 && !fake.opened[0]);
  all_closed_or_retained(); spent(&owner);
 }
 /* A verifier write/read/metadata/close failure must leave authority absent. */
 for (int i = 0; i < 7; i++) {
  owner = enrolled_setup();
  if (i == 0) fake.short_write = 6;
  if (i == 1) fake.short_read = 6;
  if (i == 2) fake.corrupt_read = 6;
  if (i == 3) fake.info[6].mode = 0644;
  if (i == 4) fake.info[6].owner = 1;
  if (i == 5) fake.info[6].links = 2;
  if (i == 6) fake.fail_closes = (1U << 6) | (1U << 3);
  CHECK(arx_guardian_commission_entry(&owner) == -1 && !fake.present[ARX_GUARDIAN_AUTHORITY_RECORD]);
  all_closed_or_retained(); spent(&owner);
  if (i == 6) CHECK(owner.file == 16 && owner.close_attempted && owner.directory.descriptors[3] == 13);
 }
 owner = enrolled_setup(); fake.input_limit = 97;
 CHECK(arx_guardian_commission_entry(&owner) == 0 && !memcmp(fake.bytes[2], verifier, 104));
 all_closed_or_retained();
 for (int i = 0; i < 3; i++) {
  owner = enrolled_setup(); fake.low_slot = 6; fake.low_fd = i; fake.fail_closes = 1U << 6;
  CHECK(arx_guardian_commission_entry(&owner) == -1 && owner.file == i && owner.close_attempted);
  CHECK(!fake.present[ARX_GUARDIAN_AUTHORITY_RECORD]); all_closed_or_retained(); spent(&owner);
 }
}
int main(void)
{
 struct arx_guardian_initial_owner owner;
 unsigned char changed[368], changed_baseline[12000];
 int i, calls;
 baseline_size = literal("internal/policycompiler/testdata/initial-baseline.bin", baseline, sizeof(baseline));
 CHECK(baseline_size == 9961 && literal("internal/policycompiler/testdata/initial-record.bin", record, sizeof(record)) == 368);
 CHECK(literal("internal/adminverifier/testdata/enrollment.bin", verifier, sizeof(verifier)) == 104);
 owner = setup();
 if (arx_guardian_commission_admission()) {
  CHECK(arx_guardian_commission_initial(&owner, record, baseline, baseline_size) == -1);
  CHECK(!fake.calls && owner.phase == ARX_GUARDIAN_INITIAL_NEW); entry_cases(); enrolled_cases(); return 0;
 }
 CHECK(arx_guardian_commission_initial(&owner, record, baseline, baseline_size) == 0);
 CHECK(!strcmp(fake.trace, "hhRSNOSNOSNOSSNSNSNSCCCSaaaaaoFWFBBBYFCnZaaoFWFBYFCnZaananSC"));
 CHECK(owner.phase == ARX_GUARDIAN_INITIAL_STORAGE_PREPARED && owner.file == -1);
 CHECK(!memcmp(fake.bytes[0], record, 368) && !memcmp(fake.bytes[1], baseline, baseline_size));
 all_closed_or_retained(); spent(&owner);
 for (i = 1; i <= 60; i++) { owner = setup(); fake.fail = i; rejected(&owner, record, baseline, baseline_size); }
 for (i = 1; i <= 5; i++) { owner = setup(); fake.present[i] = 1; rejected(&owner, record, baseline, baseline_size); }
 for (i = 0; i < 9; i++) {
  owner = setup();
  if (i == 0) fake.short_write = 1;
  if (i == 1) fake.short_read = 1;
  if (i == 2) fake.corrupt_read = 1;
  if (i == 3) fake.drift = 38;
  if (i == 4) fake.bad_inode = 56;
  if (i == 5) fake.appear = 54;
  if (i == 6) fake.short_write = 4;
  if (i == 7) fake.short_read = 4;
  if (i == 8) fake.corrupt_read = 4;
  rejected(&owner, record, baseline, baseline_size);
 }
 owner = setup(); fake.fail_closes = (1U << 5) | (1U << 3); rejected(&owner, record, baseline, baseline_size);
 CHECK(owner.file == 15 && owner.close_attempted && owner.directory.descriptors[3] == 13);
 for (int f = 4; f <= 5; f++) for (i = 0; i < 3; i++) {
  owner = setup(); fake.low_slot = f; fake.low_fd = i; fake.fail_closes = 1U << f;
  rejected(&owner, record, baseline, baseline_size); CHECK(owner.file == i && owner.close_attempted);
 }
 for (int f = 4; f <= 5; f++) for (i = 0; i < 8; i++) {
  owner = setup();
  if (i == 0) fake.info[f].kind = ARX_GUARDIAN_STORE_DIRECTORY;
  if (i == 1) fake.info[f].owner = 1;
  if (i == 2) fake.info[f].group = 1;
  if (i == 3) fake.info[f].mode = 0644;
  if (i == 4) fake.info[f].links = 2;
  if (i == 5) fake.info[f].device = 2;
  if (i == 6) fake.info[f].mtime_nanoseconds = -1;
  if (i == 7) fake.info[f].ctime_nanoseconds = 1000000000;
  rejected(&owner, record, baseline, baseline_size);
 }
 for (i = 0; i < 8; i++) {
  owner = setup(); memcpy(changed, record, sizeof(changed));
  if (i == 0) changed[47] = 1;
  if (i == 1) changed[80] ^= 1;
  if (i == 2) changed[112] ^= 1;
  if (i == 3) changed[144] ^= 1;
  if (i == 4) changed[176] ^= 1;
  if (i == 5) changed[208] ^= 1;
  if (i == 6) memset(changed + 8, 0, 32);
  if (i == 7) changed[240] = 'x';
  rejected(&owner, changed, baseline, baseline_size); CHECK(!fake.opened[0]);
 }
 owner = setup(); rejected(&owner, record, baseline, 23); CHECK(!fake.calls);
 owner = setup(); rejected(&owner, record, baseline, ARX_GUARDIAN_BASELINE_MAX + 1U); CHECK(!fake.calls);
 owner = setup(); memcpy(changed_baseline, baseline, baseline_size); changed_baseline[8] = 255;
 rejected(&owner, record, changed_baseline, baseline_size); CHECK(!fake.opened[0]);
 owner = setup(); memcpy(changed_baseline, baseline, baseline_size); changed_baseline[24] ^= 1;
 rejected(&owner, record, changed_baseline, baseline_size); CHECK(!fake.opened[0]);
 owner = setup(); owner.file = 98; calls = fake.calls;
 CHECK(arx_guardian_commission_initial(&owner, record, baseline, baseline_size) == -1 && fake.calls == calls);
 entry_cases();
 enrolled_cases();
 return 0;
}
