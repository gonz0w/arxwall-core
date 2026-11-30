/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual opener + boot preparation + pending reader, fake individual OS calls.
 * No filesystem, process, network, watchdog or native fixture is accessed. */
#include "../admission.h"
#include "../store-open.h"
#include "../store-platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "fixed store fake failed at line %d\n", __LINE__); exit(1); } } while (0)
static const char old_profile[] = "openbsd-7.9-routed-static-filter-v1";
static const char new_profile[] = "openbsd-7.9-routed-static-publication-v1";
static struct {
 struct arx_guardian_store_metadata info[7];
 unsigned char record[2][368];
 unsigned char administrator[104];
 int verifier_short;
 int calls, fail, drift, inode_drift, low_slot, low_fd, fd[7], opened[7], closes[7];
 int armed_missing, missing_checks, appeared_on_check;
 unsigned int fail_closes;
 char trace[128];
} fake;
static int call(char c)
{
 CHECK(fake.calls < 127); fake.trace[fake.calls++] = c; fake.trace[fake.calls] = 0;
 return fake.calls == fake.fail ? -1 : 0;
}
static int slot(int fd)
{
 int i;
 for (i = 0; i < 7; i++) if (fake.opened[i] && fake.fd[i] == fd) return i;
 CHECK(0); return -1;
}
static void changed(struct arx_guardian_store_metadata *info)
{
 if (fake.calls == fake.drift) info->ctime_nanoseconds++;
 if (fake.calls == fake.inode_drift) info->inode += 100;
}
static int obtain(int i)
{
 CHECK(!fake.opened[i]); fake.opened[i] = 1;
 fake.fd[i] = fake.low_slot == i ? fake.low_fd : i + 10;
 return fake.fd[i];
}
int arx_guardian_path_root(void)
{ if (call('R')) return -1; return obtain(0); }
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot child,
 struct arx_guardian_store_metadata *info)
{
 CHECK(child >= 1 && child <= 3 && slot(fd) == (int)child - 1);
 if (call('N')) return -1;
 *info = fake.info[child]; changed(info); return 0;
}
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot child)
{
 CHECK(child >= 1 && child <= 3 && slot(fd) == (int)child - 1);
 if (call('O')) return -1;
 return obtain(child);
}
int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *info)
{
 int i = slot(fd);
 if (call(i < 4 ? 'S' : 'F')) return -1;
 *info = fake.info[i]; changed(info); return 0;
}
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot file,
 struct arx_guardian_store_metadata *info)
{
 CHECK(slot(fd) == 3 && (file == 1 || file == 2 || file == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER));
 if (call('n')) return -1;
 *info = fake.info[file == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER ? 6 : file + 3]; changed(info); return 0;
}
int arx_guardian_store_armed_missing(int fd)
{
 CHECK(slot(fd) == 3);
 if (call('m')) return -1;
 fake.missing_checks++;
 if (fake.missing_checks == fake.appeared_on_check) return 0;
 return fake.armed_missing;
}
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot file)
{
 CHECK(slot(fd) == 3 && (file == 1 || file == 2 || file == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER));
 if (call('o')) return -1;
 return obtain(file == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER ? 6 : file + 3);
}
ssize_t arx_guardian_initial_read(int fd, unsigned char *bytes, size_t count, size_t offset)
{
 CHECK(slot(fd) == 6 && count == 104 && offset == 0);
 if (call('V')) return -1;
 memcpy(bytes, fake.administrator, 104); return fake.verifier_short ? 103 : 104;
}
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{
 int i = slot(fd);
 CHECK(i >= 4 && count == 368); if (call('B')) return -1;
 memcpy(bytes, fake.record[i - 4], 368); return 368;
}
int arx_guardian_store_close(int fd)
{
 int i = slot(fd), failed;
 CHECK(!fake.closes[i]); fake.closes[i]++;
 failed = call('C'); return failed || (fake.fail_closes & (1U << i)) ? -1 : 0;
}
static void field(unsigned char *r, size_t off, int v) { memset(r + off, v, 32); }
static struct arx_guardian_boot_owner setup(int candidate)
{
 struct arx_guardian_boot_owner owner = {
  {{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
  {-1, -1, ARX_GUARDIAN_PENDING_NEW}, ARX_GUARDIAN_BOOT_NEW
 };
 unsigned char *a, *h;
 int i;
 memset(&fake, 0, sizeof(fake)); fake.low_slot = -1; fake.low_fd = 2;
 for (i = 0; i < 7; i++) {
  fake.info[i].kind = i < 4 ? ARX_GUARDIAN_STORE_DIRECTORY : ARX_GUARDIAN_STORE_REGULAR;
  fake.info[i].mode = i == 3 ? 0700 : i < 4 ? 0755 : 0600;
  fake.info[i].device = 7; fake.info[i].inode = (uint64_t)(100 + i);
  fake.info[i].links = i < 4 ? 2 : 1; fake.info[i].size = i < 4 ? 512 : 368;
 }
 fake.info[6].size = 104;
 memcpy(fake.administrator, "ARXAV01\n", 8);
 memset(fake.administrator + 8, 0x11, 32);
 memset(fake.administrator + 40, 0x44, 32);
 /* Public synthetic comparison data, never a generated or real credential. */
 memset(fake.administrator + 72, 0x77, 32);
 /* Independent literal current-job41/42/43 bindings, not a product encoder. */
 a = fake.record[0]; h = fake.record[1];
 memcpy(a, "ARXAR01\n", 8); field(a, 8, 0x11); a[47] = 42;
 field(a, 48, 0x22); field(a, 80, 0x44); field(a, 112, 0x66); field(a, 144, 0x77);
 field(a, 176, 0x88); field(a, 208, 0x99); memcpy(a + 240, new_profile, sizeof(new_profile));
 field(a, 304, 0xaa); field(a, 336, 0x55);
 memcpy(h, "ARXCF01\n", 8); field(h, 8, 0x11);
 if (candidate) {
  h[47] = 43; field(h, 48, 0x22); field(h, 80, 0x44); field(h, 112, 0x66); field(h, 144, 0x77);
  field(h, 176, 0x88); field(h, 208, 0x99); memcpy(h + 240, new_profile, sizeof(new_profile));
  field(h, 304, 0xaa); field(h, 336, 0x55);
 } else {
  h[47] = 41; field(h, 48, 0x33); field(h, 80, 0x01); field(h, 112, 0x02); field(h, 144, 0x03);
  field(h, 176, 0x66); field(h, 208, 0x77); memcpy(h + 240, old_profile, sizeof(old_profile));
  field(h, 304, 0x04); field(h, 336, 0x44);
 }
 return owner;
}
static void zero(const struct arx_guardian_recovery_intent *intent)
{ unsigned char expected[sizeof(*intent)] = {0}; CHECK(!memcmp(intent, expected, sizeof(*intent))); }
static void spent(struct arx_guardian_store_owner *owner)
{
 int calls = fake.calls;
 CHECK(arx_guardian_store_acquire(owner) == -1);
 CHECK(arx_guardian_store_release(owner) == -1); CHECK(fake.calls == calls);
}
static void all_attempted(const struct arx_guardian_store_owner *owner)
{
 int i;
 for (i = 0; i < 4; i++) {
  CHECK(fake.closes[i] == fake.opened[i]);
  if (owner->descriptors[i] >= 0) CHECK(fake.opened[i] && fake.closes[i] == 1);
 }
}
static void opener(void)
{
 struct arx_guardian_boot_owner owner;
 int i, j;
 owner = setup(0);
 CHECK(arx_guardian_store_acquire(&owner.directory) == 0);
 CHECK(!strcmp(fake.trace, "RSNOSNOSNOSSNSNSNSCCC"));
 CHECK(owner.directory.phase == ARX_GUARDIAN_STORE_OPEN && owner.directory.descriptors[3] == 13);
 for (i = 0; i < 3; i++) CHECK(owner.directory.descriptors[i] == -1 && fake.closes[i] == 1);
 CHECK(!fake.closes[3]); CHECK(arx_guardian_store_release(&owner.directory) == 0);
 CHECK(owner.directory.phase == ARX_GUARDIAN_STORE_CLOSED); all_attempted(&owner.directory); spent(&owner.directory);
 /* Every failure boundary in the independent21-call successful trace. */
 for (i = 1; i <= 21; i++) {
  owner = setup(0); fake.fail = i;
  CHECK(arx_guardian_store_acquire(&owner.directory) == -1);
  CHECK(owner.directory.phase == ARX_GUARDIAN_STORE_UNSAFE);
  all_attempted(&owner.directory); spent(&owner.directory);
 }
 for (i = 0; i < 4; i++) {
  for (j = 0; j < 8; j++) {
   owner = setup(0);
   if (j == 0) fake.info[i].kind = ARX_GUARDIAN_STORE_REGULAR;
   if (j == 1) fake.info[i].owner = 1;
   if (j == 2) fake.info[i].group = 1;
   if (j == 3) fake.info[i].mode |= 0020;
   if (j == 4) fake.info[i].links = 0;
   if (j == 5) fake.info[i].mtime_nanoseconds = -1;
   if (j == 6) fake.info[i].ctime_nanoseconds = 1000000000;
   if (j == 7) fake.info[i == 0 ? 1 : i].device = 8;
   CHECK(arx_guardian_store_acquire(&owner.directory) == -1);
   all_attempted(&owner.directory); spent(&owner.directory);
  }
 }
 /* Every opened/final metadata observation in independent trace. */
 { static const int observations[] = {5, 8, 11, 12, 13, 14, 15, 16, 17, 18};
  for (i = 0; i < (int)(sizeof(observations) / sizeof(observations[0])); i++) {
   for (j = 0; j < 2; j++) {
    owner = setup(0); if (j) fake.inode_drift = observations[i]; else fake.drift = observations[i];
    CHECK(arx_guardian_store_acquire(&owner.directory) == -1);
    all_attempted(&owner.directory); spent(&owner.directory);
   }
  }
 }
 for (i = 0; i < 4; i++) for (j = i + 1; j < 4; j++) {
  owner = setup(0); fake.fail_closes = (1U << i) | (1U << j);
  CHECK(arx_guardian_store_acquire(&owner.directory) == -1);
  CHECK(owner.directory.descriptors[i] == i + 10 && owner.directory.descriptors[j] == j + 10);
  all_attempted(&owner.directory); spent(&owner.directory);
 }
 for (int low = 0; low < 3; low++) for (i = 0; i < 4; i++) for (j = 0; j < 2; j++) {
  owner = setup(0); fake.low_slot = i; fake.low_fd = low; fake.fail_closes = j ? 1U << i : 0;
  CHECK(arx_guardian_store_acquire(&owner.directory) == -1);
  CHECK(owner.directory.descriptors[i] == (j ? low : -1));
  all_attempted(&owner.directory); spent(&owner.directory);
 }
 owner = setup(0); CHECK(arx_guardian_store_acquire(&owner.directory) == 0);
 fake.fail_closes = 1U << 3; CHECK(arx_guardian_store_release(&owner.directory) == -1);
 CHECK(owner.directory.descriptors[3] == 13); all_attempted(&owner.directory); spent(&owner.directory);
 owner = setup(0); owner.directory.descriptors[0] = 30;
 CHECK(arx_guardian_store_acquire(&owner.directory) == -1 && !fake.calls);
 CHECK(arx_guardian_store_acquire(NULL) == -1 && !fake.calls);
}
static void composition(void)
{
 struct arx_guardian_boot_owner owner;
 struct arx_guardian_recovery_intent intent;
 int i, calls;
 if (arx_guardian_boot_admission()) {
  owner = setup(0); memset(&intent, 0xa5, sizeof(intent));
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(!fake.calls);
  CHECK(owner.phase == ARX_GUARDIAN_BOOT_NEW);
  CHECK(arx_guardian_boot_prepare(NULL, &intent) == -1); zero(&intent); CHECK(!fake.calls);
  return;
 }
 /* Positive source-only fixture replaces admission.c, never OS boundaries. */
 for (i = 0; i < 2; i++) {
  owner = setup(i); CHECK(arx_guardian_boot_prepare(&owner, &intent) == 0);
  CHECK(!strcmp(fake.trace, "RSNOSNOSNOSSNSNSNSCCCmSnoFBFCnnoFBFCnSC"));
  CHECK(intent.choice == (i ? ARX_GUARDIAN_RECOVERY_CANDIDATE : ARX_GUARDIAN_RECOVERY_PREVIOUS));
  CHECK(intent.persisted_sequence == (i ? 43U : 41U));
  CHECK(!strcmp(intent.compiler_profile, i ? new_profile : old_profile));
  CHECK(owner.pending.store == -1 && owner.pending.unresolved_file == -1);
  CHECK(owner.phase == ARX_GUARDIAN_BOOT_PREPARED); calls = fake.calls;
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(fake.calls == calls);
 }
 for (i = 1; i <= 39; i++) {
  owner = setup(0); fake.fail = i; memset(&intent, 0xa5, sizeof(intent));
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent);
  CHECK(owner.phase == ARX_GUARDIAN_BOOT_UNSAFE); calls = fake.calls;
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(fake.calls == calls);
  all_attempted(&owner.directory);
 }
 owner = setup(0); fake.fail_closes = (1U << 4) | (1U << 3);
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent);
 CHECK(owner.pending.unresolved_file == 14 && owner.directory.descriptors[3] == 13 && owner.pending.store == 13);
 calls = fake.calls; CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); CHECK(fake.calls == calls);
 owner = setup(0); fake.record[1][8] ^= 1;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); all_attempted(&owner.directory);
 owner = setup(0); owner.pending.unresolved_file = 99;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(!fake.calls);
}

static struct arx_guardian_boot_owner initial_setup(void)
{
 struct arx_guardian_boot_owner owner = setup(0);
 unsigned char *h = fake.record[1];
 fake.armed_missing = 1;
 /* Independent initial sequence0, epoch11, root commit44 and baseline66/77.
  * This does not represent fresh-target custody or authorize commissioning. */
 h[47] = 0; field(h, 80, 0x44); field(h, 112, 0x66); field(h, 144, 0x77);
 return owner;
}

static void initial_composition(void)
{
 struct arx_guardian_boot_owner owner;
 struct arx_guardian_recovery_intent intent;
 int i, calls;
 if (arx_guardian_boot_admission()) {
  owner = initial_setup(); memset(&intent, 0xa5, sizeof(intent));
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(!fake.calls);
  return;
 }
 owner = initial_setup(); CHECK(arx_guardian_boot_prepare(&owner, &intent) == 0);
 CHECK(!strcmp(fake.trace, "RSNOSNOSNOSSNSNSNSCCCmSnnoFBFCnmSC"));
 CHECK(intent.choice == ARX_GUARDIAN_RECOVERY_INITIAL && intent.persisted_sequence == 0);
 for (i = 0; i < 32; i++) {
  CHECK(intent.persisted_epoch[i] == 0x11 && intent.journal_job[i] == 0);
  CHECK(intent.confirmed_commit[i] == 0x44 && intent.policy_revision[i] == 0x66 && intent.bundle_digest[i] == 0x77);
 }
 CHECK(!strcmp(intent.compiler_profile, old_profile));
 CHECK(!fake.opened[4] && !fake.closes[4] && fake.opened[5] && fake.closes[5] == 1);
 CHECK(owner.phase == ARX_GUARDIAN_BOOT_PREPARED && owner.pending.unresolved_file == -1 && owner.pending.store == -1);
 calls = fake.calls;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(fake.calls == calls);
 for (i = 1; i <= 34; i++) {
  owner = initial_setup(); fake.fail = i; memset(&intent, 0xa5, sizeof(intent));
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent);
  CHECK(owner.phase == ARX_GUARDIAN_BOOT_UNSAFE); all_attempted(&owner.directory);
  calls = fake.calls; CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); CHECK(fake.calls == calls);
 }
 for (i = 0; i < 5; i++) {
  owner = initial_setup();
  if (i == 0) fake.record[1][47] = 1;
  if (i == 1) fake.record[1][80] ^= 1;
  if (i == 2) fake.record[1][112] ^= 1;
  if (i == 3) fake.record[1][144] ^= 1;
  if (i == 4) fake.info[5].device = 8;
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); all_attempted(&owner.directory);
 }
 owner = initial_setup(); fake.appeared_on_check = 2;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); all_attempted(&owner.directory);
 owner = initial_setup(); fake.drift = 33;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); all_attempted(&owner.directory);
 owner = initial_setup(); fake.fail_closes = (1U << 5) | (1U << 3);
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent);
 CHECK(owner.pending.unresolved_file == 15 && owner.directory.descriptors[3] == 13 && owner.pending.store == 13);
 calls = fake.calls; CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); CHECK(fake.calls == calls);
 /* Missing armed is not a fallback for malformed current-job authority. */
 owner = setup(0); fake.record[1][47] = 0;
 CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent);
 CHECK(fake.missing_checks == 1);
}
static void enrollment_zero(const unsigned char *record)
{ unsigned char empty[104] = {0}; CHECK(!memcmp(record, empty, sizeof(empty))); }

static void enrolled_composition(void)
{
 static const char initial_trace[] = "RSNOSNOSNOSSNSNSNSCCCmSnnoFBFCnmSSnoFVFCnSC";
 struct arx_guardian_boot_owner owner;
 struct arx_guardian_recovery_intent intent;
 unsigned char record[104];
 int calls, i, j;
 owner = initial_setup(); memset(record, 0xa5, sizeof(record));
 if (arx_guardian_boot_admission()) {
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
  zero(&intent); enrollment_zero(record); CHECK(!fake.calls); return;
 }
 CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, NULL) == -1);
 zero(&intent); CHECK(!fake.calls);
 CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == 0);
 CHECK(!strcmp(fake.trace, initial_trace)); CHECK(!memcmp(record, fake.administrator, 104));
 CHECK(intent.choice == ARX_GUARDIAN_RECOVERY_INITIAL && fake.closes[6] == 1);
 CHECK(owner.phase == ARX_GUARDIAN_BOOT_PREPARED && owner.pending.unresolved_file == -1);
 calls = fake.calls;
 CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
 zero(&intent); enrollment_zero(record); CHECK(fake.calls == calls);
 /* Each intercepted failure, including verifier and final-directory closes. */
 for (i = 1; i < (int)sizeof(initial_trace); i++) {
  owner = initial_setup(); fake.fail = i; memset(record, 0xa5, sizeof(record));
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
  zero(&intent); enrollment_zero(record); CHECK(owner.phase == ARX_GUARDIAN_BOOT_UNSAFE);
  all_attempted(&owner.directory);
  CHECK(fake.closes[6] == fake.opened[6]);
  calls = fake.calls;
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1); CHECK(fake.calls == calls);
 }
 for (i = 0; i < 12; i++) {
  owner = initial_setup();
  if (i == 0) fake.info[6].kind = ARX_GUARDIAN_STORE_OTHER;
  if (i == 1) fake.info[6].owner = 1;
  if (i == 2) fake.info[6].group = 1;
  if (i == 3) fake.info[6].mode = 0644;
  if (i == 4) fake.info[6].size = 103;
  if (i == 5) fake.info[6].size = 105;
  if (i == 6) fake.info[6].links = 2;
  if (i == 7) fake.info[6].device = 8;
  if (i == 8) fake.info[6].mtime_nanoseconds = -1;
  if (i == 9) fake.info[6].ctime_nanoseconds = 1000000000;
  if (i == 10) fake.verifier_short = 1;
  if (i == 11) fake.administrator[0] ^= 1;
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
  zero(&intent); enrollment_zero(record); all_attempted(&owner.directory);
 }
 for (i = 0; i < 4; i++) {
  owner = initial_setup();
  if (i == 0) fake.administrator[8] ^= 1;
  if (i == 1) fake.administrator[40] ^= 1;
  if (i == 2) memset(fake.administrator + 40, 0, 32);
  if (i == 3) memset(fake.administrator + 72, 0, 32);
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
  zero(&intent); enrollment_zero(record);
 }
 /* Descriptor/name/directory drift in the independently fixed new read trace. */
 for (i = 35; i <= 42; i++) if (initial_trace[i - 1] == 'F' ||
     initial_trace[i - 1] == 'n' || initial_trace[i - 1] == 'S') {
  for (j = 0; j < 2; j++) {
   owner = initial_setup(); if (j) fake.inode_drift = i; else fake.drift = i;
   CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
   zero(&intent); enrollment_zero(record);
  }
 }
 for (i = 0; i < 3; i++) for (j = 0; j < 2; j++) {
  owner = initial_setup(); fake.low_slot = 6; fake.low_fd = i; fake.fail_closes = j ? 1U << 6 : 0;
  CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
  zero(&intent); enrollment_zero(record); CHECK(fake.closes[6] == 1);
  CHECK(owner.pending.unresolved_file == (j ? i : -1));
 }
 owner = initial_setup(); fake.fail_closes = (1U << 6) | (1U << 3);
 CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
 zero(&intent); enrollment_zero(record);
 CHECK(owner.pending.unresolved_file == 16 && owner.pending.store == 13 && owner.directory.descriptors[3] == 13);
 calls = fake.calls; CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == -1);
 CHECK(fake.calls == calls);
 /* Later current commits are not substituted for protected enrollment root. */
 owner = setup(1);
 CHECK(arx_guardian_boot_prepare_enrolled(&owner, &intent, record) == 0);
 CHECK(intent.confirmed_commit[0] == 0x55 && record[40] == 0x44);
}
int main(void) { opener(); composition(); initial_composition(); enrolled_composition(); return 0; }
