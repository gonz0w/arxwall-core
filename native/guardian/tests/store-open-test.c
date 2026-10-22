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
 struct arx_guardian_store_metadata info[6];
 unsigned char record[2][368];
 int calls, fail, drift, inode_drift, low_slot, low_fd, fd[6], opened[6], closes[6];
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
 for (i = 0; i < 6; i++) if (fake.opened[i] && fake.fd[i] == fd) return i;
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
 CHECK(slot(fd) == 3 && (file == 1 || file == 2));
 if (call('n')) return -1;
 *info = fake.info[file + 3]; changed(info); return 0;
}
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot file)
{
 CHECK(slot(fd) == 3 && (file == 1 || file == 2));
 if (call('o')) return -1;
 return obtain(file + 3);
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
 for (i = 0; i < 6; i++) {
  fake.info[i].kind = i < 4 ? ARX_GUARDIAN_STORE_DIRECTORY : ARX_GUARDIAN_STORE_REGULAR;
  fake.info[i].mode = i == 3 ? 0700 : i < 4 ? 0755 : 0600;
  fake.info[i].device = 7; fake.info[i].inode = (uint64_t)(100 + i);
  fake.info[i].links = i < 4 ? 2 : 1; fake.info[i].size = i < 4 ? 512 : 368;
 }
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
  CHECK(!strcmp(fake.trace, "RSNOSNOSNOSSNSNSNSCCCSnoFBFCnnoFBFCnSC"));
  CHECK(intent.choice == (i ? ARX_GUARDIAN_RECOVERY_CANDIDATE : ARX_GUARDIAN_RECOVERY_PREVIOUS));
  CHECK(intent.persisted_sequence == (i ? 43U : 41U));
  CHECK(!strcmp(intent.compiler_profile, i ? new_profile : old_profile));
  CHECK(owner.pending.store == -1 && owner.pending.unresolved_file == -1);
  CHECK(owner.phase == ARX_GUARDIAN_BOOT_PREPARED); calls = fake.calls;
  CHECK(arx_guardian_boot_prepare(&owner, &intent) == -1); zero(&intent); CHECK(fake.calls == calls);
 }
 for (i = 1; i <= 38; i++) {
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
int main(void) { opener(); composition(); return 0; }
