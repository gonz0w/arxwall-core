/* SPDX-License-Identifier: BSD-3-Clause */
/* Real reader/opener/watchdog/settlement, individually intercepted OS calls.
 * No real file, socket, process, PF, clock or hardware operation is used. */
#include "../admission.h"
#include "../commit.h"
#include "../store-platform.h"
#include "../platform.h"
#include "../records-private.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "commit fake failed at line %d\n", __LINE__); exit(1); } } while (0)
static const char old_profile[] = "openbsd-7.9-routed-static-filter-v1";
static const char new_profile[] = "openbsd-7.9-routed-static-publication-v1";
static struct {
 struct arx_guardian_store_metadata info[7];
 unsigned char record[2][368], scratch[368], expected[368];
 int calls, fail, drift, corrupt_read, short_write, short_read, existing, low_fd;
 int active[64], tag[64], closes[64], record_opens, next_fd, scratch_exists, published;
 int fail_final_close, period, automatic, known_failure, auto_drift, backwards;
 int invalidate_call, invalidate_kind;
 unsigned int fail_close_tags;
 uint64_t now;
 char trace[256];
 struct arx_guardian_watchdog *watchdog;
} fake;
static int call(char c)
{
 CHECK(fake.calls < 255); fake.trace[fake.calls++] = c; fake.trace[fake.calls] = 0;
 if (fake.calls == fake.fail) { fake.known_failure = 1; return -1; } return 0;
}
static int tag(int fd) { CHECK(fd >= 0 && fd < 64 && fake.active[fd]); return fake.tag[fd]; }
static int obtain(int kind, int fd)
{ CHECK(fd >= 0 && fd < 64 && !fake.active[fd] && !fake.closes[fd]); fake.active[fd] = 1; fake.tag[fd] = kind; return fd; }
static void metadata(int kind, struct arx_guardian_store_metadata *out)
{
 if (fake.calls == fake.invalidate_call && kind == 3) {
  if (fake.invalidate_kind) fake.info[3].owner = 1;
  else fake.info[3].mode = 0770;
  fake.known_failure = 1;
 }
 *out = fake.info[kind];
 if (fake.calls == fake.drift) { out->inode += 1000; fake.known_failure = 1; }
}
int arx_guardian_path_root(void) { if (call('R')) return -1; return obtain(0, 10); }
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot child, struct arx_guardian_store_metadata *out)
{
 CHECK(child >= 1 && child <= 3 && tag(fd) == (int)child - 1);
 if (call('N')) return -1;
 metadata(child, out); return 0;
}
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot child)
{
 CHECK(child >= 1 && child <= 3 && tag(fd) == (int)child - 1);
 if (call('O')) return -1;
 return obtain(child, 10 + child);
}
int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *out)
{
 int kind = tag(fd);
 if (call(kind < 4 ? 'S' : kind == 6 ? 't' : 'f')) return -1;
 metadata(kind, out); return 0;
}
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot file, struct arx_guardian_store_metadata *out)
{
 CHECK(tag(fd) == 3 && file >= 1 && file <= 3);
 if (call(file == 3 ? 'p' : 'n')) return -1;
 CHECK(file != 3 || fake.scratch_exists); metadata(file + 3, out); return 0;
}
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot file)
{
 CHECK(tag(fd) == 3 && (file == 1 || file == 2));
 if (call('o')) return -1;
 fake.record_opens++; return obtain(file + 3, fake.next_fd++);
}
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{
 int kind = tag(fd); CHECK(kind >= 4 && count == 368);
 if (call('b')) return -1;
 memcpy(bytes, kind == 6 ? fake.scratch : fake.record[kind - 4], 368);
 if (fake.calls == fake.corrupt_read) bytes[8] ^= 1;
 if (fake.calls == fake.short_read) return 367;
 return 368;
}
int arx_guardian_store_close(int fd)
{
 int kind = tag(fd), failed;
 /* Known errors must invalidate the actual owner before any cleanup closes. */
 if (fake.known_failure) CHECK(fake.watchdog->phase == ARX_GUARDIAN_UNSAFE);
 CHECK(!fake.closes[fd]); fake.closes[fd]++;
 failed = call('C');
 if (fake.fail_close_tags & (1U << kind)) failed = -1;
 if (fake.fail_final_close && kind == 5 && fake.record_opens == 5) failed = -1;
 if (failed) { fake.known_failure = 1; return -1; }
 fake.active[fd] = 0; return 0;
}
int arx_guardian_commit_open(int fd)
{
 CHECK(tag(fd) == 3); if (call('T')) return -1;
 if (fake.existing) return -1;
 fake.scratch_exists = 1; return obtain(6, fake.low_fd < 0 ? 30 : fake.low_fd);
}
ssize_t arx_guardian_commit_bytes(int fd, const unsigned char *bytes, size_t count)
{
 CHECK(tag(fd) == 6 && count == 368); if (call('W')) return -1;
 memcpy(fake.scratch, bytes, 368); fake.info[6].size = fake.short_write ? 367 : 368;
 fake.info[6].ctime_nanoseconds = 1; fake.info[6].mtime_nanoseconds = 1;
 return fake.short_write ? 367 : 368;
}
int arx_guardian_commit_file_sync(int fd)
{ CHECK(tag(fd) == 6); return call('Y'); }
int arx_guardian_commit_publish(int fd)
{
 int failed; CHECK(tag(fd) == 3 && fake.scratch_exists); failed = call('P');
 /* Also model error after a possible publication: never undo or retry it. */
 memcpy(fake.record[1], fake.scratch, 368); fake.info[5] = fake.info[6];
 fake.published = 1; fake.scratch_exists = 0; return failed;
}
int arx_guardian_commit_directory_sync(int fd)
{ CHECK(tag(fd) == 3 && fake.published); return call('Z'); }
int arx_guardian_clock(uint64_t *now)
{
 if (call('k')) return -1;
 *now = fake.backwards == fake.calls ? 0 : fake.now; return 0;
}
int arx_guardian_period_read(int *period)
{ if (call('r')) return -1; *period = fake.period; return 0; }
int arx_guardian_auto_read(int *automatic)
{ if (call('a')) return -1; *automatic = fake.auto_drift == fake.calls ? 1 : fake.automatic; return 0; }
int arx_guardian_period_write(int period)
{ if (call('w')) return -1; fake.period = period; return 0; }
int arx_guardian_auto_write(int automatic)
{ if (call('A')) return -1; fake.automatic = automatic; return 0; }
static void field(unsigned char *r, size_t off, int v) { memset(r + off, v, 32); }
static struct arx_guardian_commit_owner setup(struct arx_guardian_watchdog *watchdog, int carry)
{
 struct arx_guardian_commit_owner owner = {
  {{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
  {-1, -1, ARX_GUARDIAN_PENDING_NEW}, -1, ARX_GUARDIAN_COMMIT_NEW
 };
 unsigned char *a, *h, *e; int i;
 memset(&fake, 0, sizeof(fake)); memset(watchdog, 0, sizeof(*watchdog));
 fake.watchdog = watchdog; fake.low_fd = -1; fake.next_fd = 20; fake.now = 1;
 for (i = 0; i < 7; i++) {
  fake.info[i].kind = i < 4 ? ARX_GUARDIAN_STORE_DIRECTORY : ARX_GUARDIAN_STORE_REGULAR;
  fake.info[i].mode = i == 3 ? 0700 : i < 4 ? 0755 : 0600;
  fake.info[i].device = 7; fake.info[i].inode = (uint64_t)(100 + i);
  fake.info[i].links = i < 4 ? 2 : 1; fake.info[i].size = i < 4 ? 512 : i == 6 ? 0 : 368;
 }
 a = fake.record[0]; h = fake.record[1]; e = fake.expected;
 memcpy(a, "ARXAR01\n", 8); field(a, 8, 0x11); a[47] = carry ? 0 : 42; a[46] = carry ? 1 : 0;
 field(a, 48, 0x22); field(a, 80, 0x44); field(a, 112, 0x66); field(a, 144, 0x77);
 field(a, 176, 0x88); field(a, 208, 0x99); memcpy(a + 240, new_profile, sizeof(new_profile)); field(a, 304, 0xaa); field(a, 336, 0x55);
 memcpy(h, "ARXCF01\n", 8); field(h, 8, 0x11); h[47] = carry ? 255 : 41;
 field(h, 48, 0x33); field(h, 80, 0x01); field(h, 112, 0x02); field(h, 144, 0x03);
 field(h, 176, 0x66); field(h, 208, 0x77); memcpy(h + 240, old_profile, sizeof(old_profile)); field(h, 304, 0x04); field(h, 336, 0x44);
 /* Independent full candidate literal: no product encoder or armed-byte copy. */
 memcpy(e, "ARXCF01\n", 8); field(e, 8, 0x11); e[47] = carry ? 1 : 43; e[46] = carry ? 1 : 0;
 field(e, 48, 0x22); field(e, 80, 0x44); field(e, 112, 0x66); field(e, 144, 0x77);
 field(e, 176, 0x88); field(e, 208, 0x99); memcpy(e + 240, new_profile, sizeof(new_profile)); field(e, 304, 0xaa); field(e, 336, 0x55);
 CHECK(arx_guardian_watchdog_arm(watchdog, 4, 4) == 0);
 CHECK(arx_guardian_watchdog_admit(watchdog) == 0);
 fake.now = UINT64_C(121000000001); /* Timely admitted, settlement after120s. */
 fake.calls = 0; fake.trace[0] = 0; return owner;
}
static void spent(struct arx_guardian_commit_owner *owner, struct arx_guardian_watchdog *watchdog)
{
 int calls = fake.calls;
 CHECK(arx_guardian_installed_commit(owner, watchdog) == -1); CHECK(fake.calls == calls);
}
static void rejected(struct arx_guardian_commit_owner *owner, struct arx_guardian_watchdog *watchdog)
{
 CHECK(arx_guardian_installed_commit(owner, watchdog) == -1);
 CHECK(owner->phase == ARX_GUARDIAN_COMMIT_UNSAFE && watchdog->phase == ARX_GUARDIAN_UNSAFE);
 spent(owner, watchdog);
}
int main(void)
{
 struct arx_guardian_watchdog watchdog; struct arx_guardian_commit_owner owner; int i;
 owner = setup(&watchdog, 0);
 if (arx_guardian_installed_admission()) {
  CHECK(arx_guardian_installed_commit(&owner, &watchdog) == -1 && !fake.calls);
  CHECK(owner.phase == ARX_GUARDIAN_COMMIT_NEW && watchdog.phase == ARX_GUARDIAN_COMMITTING);
  CHECK(arx_guardian_installed_commit(NULL, NULL) == -1 && !fake.calls); return 0;
 }
 for (i = 0; i < 2; i++) {
  owner = setup(&watchdog, i); CHECK(arx_guardian_installed_commit(&owner, &watchdog) == 0);
  CHECK(!strcmp(fake.trace, "RSNOSNOSNOSSNSNSNSCCC" "SnofbfCnnofbfCnS" "S" "TtWtbYt" "krawrak" "Cp" "nofbfCn" "nofbfCn" "P" "krawrak" "Z" "krawrak" "nofbfCn" "SC"));
  CHECK(fake.calls == 93 && fake.published && !fake.scratch_exists);
  CHECK(!memcmp(fake.record[1], fake.expected, 368));
  CHECK(owner.phase == ARX_GUARDIAN_STORAGE_SETTLED && watchdog.phase == ARX_GUARDIAN_COMMITTING && watchdog.progress == 3);
  CHECK(owner.scratch == -1 && owner.pending.store == -1 && owner.pending.unresolved_file == -1);
  CHECK(arx_guardian_watchdog_expire(&watchdog) == 0); CHECK(fake.calls == 93); spent(&owner, &watchdog);
 }
 for (i = 1; i <= 93; i++) { owner = setup(&watchdog, 0); fake.fail = i; rejected(&owner, &watchdog); }
 for (i = 0; i < 3; i++) { owner = setup(&watchdog, 0); fake.low_fd = i; rejected(&owner, &watchdog); CHECK(fake.closes[i] == 1 && !fake.published); }
 owner = setup(&watchdog, 0); fake.existing = 1; fake.scratch_exists = 1; memset(fake.scratch, 0xa5, 368);
 rejected(&owner, &watchdog); CHECK(fake.scratch_exists && !fake.published);
 for (i = 0; i < 368; i++) CHECK(fake.scratch[i] == 0xa5);
 for (i = 0; i < 2; i++) {
  owner = setup(&watchdog, 0); fake.invalidate_call = 38; fake.invalidate_kind = i;
  rejected(&owner, &watchdog); CHECK(!fake.scratch_exists && !fake.published);
 }
 owner = setup(&watchdog, 0); fake.invalidate_call = 92; rejected(&owner, &watchdog); CHECK(fake.published);
 owner = setup(&watchdog, 0); fake.short_write = 1; rejected(&owner, &watchdog); CHECK(!watchdog.progress && !fake.published);
 owner = setup(&watchdog, 0); fake.corrupt_read = 43; rejected(&owner, &watchdog); CHECK(!watchdog.progress && !fake.published);
 owner = setup(&watchdog, 0); fake.short_read = 43; rejected(&owner, &watchdog); CHECK(!watchdog.progress && !fake.published);
 { static const int observations[] = {5, 12, 25, 27, 29, 37, 40, 42, 45, 54, 57, 59, 61, 64, 66, 68, 87, 89, 91, 92};
  for (i = 0; i < (int)(sizeof(observations) / sizeof(observations[0])); i++) {
   owner = setup(&watchdog, 0); fake.drift = observations[i]; rejected(&owner, &watchdog);
  }
 }
 { static const int corruptions[] = {58, 65, 88};
  for (i = 0; i < 3; i++) { owner = setup(&watchdog, 0); fake.corrupt_read = corruptions[i]; rejected(&owner, &watchdog); CHECK(fake.published == (i == 2)); }
 }
 for (i = 0; i < 5; i++) {
  owner = setup(&watchdog, 0);
  if (i == 0) fake.info[6].size = 1;
  if (i == 1) fake.info[6].mode = 0640;
  if (i == 2) fake.info[6].device = 8;
  if (i == 3) fake.info[6].links = 2;
  if (i == 4) fake.info[6].owner = 1;
  rejected(&owner, &watchdog); CHECK(!fake.published);
 }
 owner = setup(&watchdog, 0); memcpy(fake.record[1], fake.expected, 368); rejected(&owner, &watchdog); CHECK(!fake.scratch_exists);
 owner = setup(&watchdog, 0); fake.fail = 41; fake.fail_close_tags = (1U << 6) | (1U << 3); rejected(&owner, &watchdog);
 CHECK(owner.scratch == 30 && owner.directory.descriptors[3] == 13 && fake.closes[30] == 1 && fake.closes[13] == 1);
 owner = setup(&watchdog, 0); fake.fail_final_close = 1; fake.fail_close_tags = 1U << 3; rejected(&owner, &watchdog);
 CHECK(owner.pending.unresolved_file == 24 && owner.directory.descriptors[3] == 13 && fake.closes[24] == 1 && fake.closes[13] == 1);
 owner = setup(&watchdog, 0); fake.auto_drift = 51; rejected(&owner, &watchdog); CHECK(!fake.published);
 owner = setup(&watchdog, 0); fake.backwards = 52; rejected(&owner, &watchdog); CHECK(!fake.published);
 owner = setup(&watchdog, 0); watchdog.phase = ARX_GUARDIAN_ARMED;
 CHECK(arx_guardian_installed_commit(&owner, &watchdog) == -1 && !fake.calls);
 owner = setup(&watchdog, 0); watchdog.progress = 1;
 CHECK(arx_guardian_installed_commit(&owner, &watchdog) == -1 && !fake.calls);
 CHECK(arx_guardian_installed_commit(NULL, &watchdog) == -1 && !fake.calls);
 { struct arx_guardian_record output;
  owner = setup(&watchdog, 0); owner.pending.store = 13; owner.pending.unresolved_file = 99;
  CHECK(arx_guardian_record_read(&owner.pending, ARX_GUARDIAN_ARMED_RECORD, &output, NULL, &watchdog) == -1);
  CHECK(!fake.calls && owner.pending.unresolved_file == 99 && watchdog.phase == ARX_GUARDIAN_UNSAFE);
 }
 return 0;
}
