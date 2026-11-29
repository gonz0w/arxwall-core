/* SPDX-License-Identifier: BSD-3-Clause */
/* Only fopen of seven retained PUBLIC synthetic byte literals is real. Every
 * target/process/PF/path/time/durability syscall boundary is intercepted. */
#include "../install.h"
#include "../admission.h"
#include "../initial.h"
#include "../compiler.h"
#include "../watchdog.h"
#include "../platform.h"
#include "../lan-platform.h"
#include "../install-platform.h"
#include "initial-install-labels.h"
#include "pending-install-labels.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"initial install fixture line %d\n",__LINE__); exit(1); } } while (0)
/* V1 regression must never obtain V2 producers from fixture authority. Actual
 * V2 composition has its own install-v2-test; these are unreached refusals. */
int arx_guardian_compiler_attempt_begin(const unsigned char *b,size_t n,const struct arx_guardian_compiler_attempt **p)
{(void)b;(void)n;(void)p;CHECK(0);return -1;}
int arx_guardian_compiler_attempt_step(const struct arx_guardian_compiler_attempt *p)
{(void)p;CHECK(0);return -1;}
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *p)
{(void)p;CHECK(0);return -1;}
const unsigned char *arx_guardian_compiler_attempt_output(const struct arx_guardian_compiler_attempt *p,size_t *n)
{(void)p;(void)n;CHECK(0);return NULL;}
int arx_guardian_compiler_attempt_release(const struct arx_guardian_compiler_attempt *p)
{(void)p;CHECK(0);return -1;}
int arx_guardian_install_entropy(unsigned char out[32])
{(void)out;CHECK(0);return -1;}
int arx_guardian_install_context_capture(int f,uint32_t t,uint32_t n,struct arx_guardian_install_context *o)
{(void)f;(void)t;(void)n;(void)o;CHECK(0);return -1;}
int arx_guardian_lan_plan_review(const struct arx_guardian_apply_plan *p,int f,uint32_t t,uint32_t n,const unsigned char (*l)[64],struct arx_guardian_lan_profile *o)
{(void)p;(void)f;(void)t;(void)n;(void)l;(void)o;CHECK(0);return -1;}
int arx_guardian_lan_plan_candidate(struct arx_guardian_activation *a,int f,uint32_t t,uint32_t n,const unsigned char (*l)[64],struct arx_guardian_lan_profile *o)
{(void)a;(void)f;(void)t;(void)n;(void)l;(void)o;CHECK(0);return -1;}
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *l,const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_confirmation_data *o)
{(void)l;(void)p;(void)o;CHECK(0);return -1;}
enum { ROOT = 0, ETC, ARX, STORE, AUTHORITY, VERIFIER, BASELINE, STAGE, PROGRAM, PF, ARMED, CANDIDATE, CANDIDATE_STAGE, TERMINAL, OBJECTS };
static unsigned char frame[12000], record[368], administrator[104];
static unsigned char canonical_frame[12000], canonical_record[368];
static unsigned char candidate[12000], canonical_candidate[12000], armed[368], canonical_armed[368], confirmed[368], recovered[368];
static size_t frame_size, pf_offset, pf_size, candidate_size;

static struct {
 struct arx_guardian_store_metadata info[OBJECTS];
 struct { int object, live, writable, closes; uint32_t cursor, version, ticket; } fd[512];
 int pending, changed_armed, stage_object, candidate_exists;
 int activation_mode, candidate_stage_exists, active_candidate, child_input, child_pid, last_flush_birth;
 int watch_period, watch_automatic, terminal_exists, lan_allow, fail_end, fail_publish, fail_disarm, delayed_settlement;
 int expire_activation, expire_on_consume, plan_calls, lan_retirement_unknown, plan_fail;
 int terminal_short, terminal_bad_read, terminal_bad_final, terminal_bad_map, ambiguous_publish;
 int carry_eof_probes, fail_carry_eof;
 int fail_file_sync_object, fail_directory_sync;
 unsigned int fail_close_objects;
 const struct arx_guardian_activation_prearm *prearm;
 uint64_t watch_now;
 unsigned char secondary_stage[12000], terminal[368];
 int born_pids[4];
 int compiler_ready, compiler_bad_current, compiler_missing, compiler_noop, compiler_released;
 int next, calls, fail, born, reaped, stage_exists, staged, child_live, waited, signalled, flushes;
 int bad_digest, bad_header, full_header_drift, short_write, short_read, corrupt_read, bad_label, bad_number, count_error, anchors;
 int bad_program, birth_result, wait_result, child_status, hang, unknown_signal, changed_authority, pf_stopped;
 int low_object, low_fd, bad_metadata, bad_metadata_field, bad_stage_bytes;
 int drift_at, inode_at, fail_close_object;
 uint64_t time;
 uint32_t active_version;
 unsigned char stage[12000];
 char trace[8192];
} f;
static const unsigned char *selected_frame(void) { return f.pending == 2 ? candidate : frame; }
static size_t selected_offset(void) { return f.pending == 2 ? 24 + 1391 + 615 : pf_offset; }
static size_t selected_size(void) { return f.pending == 2 ? 5891 : pf_size; }
static uint32_t selected_count(void) { return f.pending == 2 ? 37 : 35; }
static unsigned char *stage_data(int obj) { return f.activation_mode && obj == CANDIDATE_STAGE ? f.secondary_stage : f.stage; }
static size_t stage_size(int obj) { return f.activation_mode ? (obj == CANDIDATE_STAGE ? 5891 : 5495) : selected_size(); }
static uint32_t active_count(void) { return f.activation_mode ? (f.active_candidate ? 37 : 35) : selected_count(); }
static int call(char c)
{ CHECK(f.calls < 8191); f.trace[f.calls++] = c; f.trace[f.calls] = 0; return f.calls == f.fail ? -1 : 0; }
static int object(int fd)
{ CHECK(fd >= 0 && fd < 512 && f.fd[fd].live); return f.fd[fd].object; }
static int obtain(int obj, int writable)
{
 int fd = f.low_object == obj ? f.low_fd : f.next++;
 CHECK(fd >= 0 && fd < 512 && !f.fd[fd].live && !f.fd[fd].closes);
 f.fd[fd].live = 1; f.fd[fd].object = obj; f.fd[fd].writable = writable;
 return fd;
}
static int file(enum arx_guardian_store_slot s)
{
 if (s == ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) return TERMINAL;
 if (s == ARX_GUARDIAN_ARMED_RECORD) return ARMED;
 if (s == ARX_GUARDIAN_CANDIDATE_BASELINE) return CANDIDATE;
 if (s == ARX_GUARDIAN_CANDIDATE_INSTALL_PF) return CANDIDATE_STAGE;
 if (s == ARX_GUARDIAN_AUTHORITY_RECORD) return AUTHORITY;
 if (s == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER) return VERIFIER;
 if (s == ARX_GUARDIAN_INITIAL_BASELINE) return BASELINE;
 if (s == ARX_GUARDIAN_INITIAL_INSTALL_PF) return STAGE;
 CHECK(0); return -1;
}
static void metadata(int obj, struct arx_guardian_store_metadata *p)
{
 *p = f.info[obj];
 if (f.calls == f.drift_at) p->ctime_nanoseconds++;
 if (f.calls == f.inode_at) p->inode++;
 if (obj == f.bad_metadata) {
  if (f.bad_metadata_field == 0) p->kind = ARX_GUARDIAN_STORE_OTHER;
  if (f.bad_metadata_field == 1) p->owner = 1;
  if (f.bad_metadata_field == 2) p->group = 1;
  if (f.bad_metadata_field == 3) p->mode = 0644;
  if (f.bad_metadata_field == 4) p->device++;
  if (f.bad_metadata_field == 5) p->links = 2;
  if (f.bad_metadata_field == 6) p->mtime_nanoseconds = -1;
  if (f.bad_metadata_field == 7) p->ctime_nanoseconds = 1000000000;
 }
}
int arx_guardian_path_root(void) { if (call('R')) return -1; return obtain(ROOT, 0); }
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot s, struct arx_guardian_store_metadata *p)
{ CHECK(object(fd) == (int)s - 1); if (call('N')) return -1; metadata(s,p); return 0; }
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot s)
{ CHECK(object(fd) == (int)s - 1); if (call('O')) return -1; return obtain(s,0); }
int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *p)
{ int obj = object(fd); if (call('S')) return -1; metadata(obj,p); return 0; }
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot s, struct arx_guardian_store_metadata *p)
{ CHECK(object(fd) == STORE); if (call('n')) return -1; metadata(file(s),p); return 0; }
int arx_guardian_store_armed_missing(int fd) { CHECK(object(fd) == STORE); return call('m') ? -1 : !f.pending; }
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot s)
{ CHECK(object(fd) == STORE); if (call('o')) return -1; return obtain(file(s),0); }
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t size)
{
 int obj = object(fd); CHECK((obj == AUTHORITY || obj == ARMED || obj == TERMINAL) && size == 368); if (call('B')) return -1;
 memcpy(bytes,obj == ARMED ? armed : obj == TERMINAL ? f.terminal : record,368);
 if(obj==TERMINAL && f.terminal_bad_read) bytes[0]^=1;
 if (((f.changed_authority && obj == AUTHORITY) || (f.changed_armed && obj == ARMED)) && f.born) bytes[48] ^= 1;
 return 368;
}
ssize_t arx_guardian_initial_read(int fd, unsigned char *bytes, size_t size, size_t offset)
{
 int obj = object(fd); const unsigned char *data;
 CHECK(size && size <= 4096);
 if (call('b')) return -1;
 if (obj == VERIFIER) { CHECK(size == 104 && !offset); data = administrator; }
 else if (obj == BASELINE) { CHECK(offset + size <= frame_size); data = frame + offset; }
 else if (obj == CANDIDATE) { CHECK(offset + size <= f.info[CANDIDATE].size); data = candidate + offset; }
 else if (obj == ARMED) { CHECK(offset + size <= 368); data = armed + offset; }
 else { CHECK((obj == f.stage_object || (f.activation_mode && (obj == STAGE || obj == CANDIDATE_STAGE))) && offset + size <= f.info[obj].size); data = stage_data(obj) + offset; }
 memcpy(bytes,data,size);
 if (f.bad_header && obj == BASELINE && size == 24) bytes[0] ^= 1;
 if (f.full_header_drift && obj == BASELINE && !offset && size > 24) bytes[8] ^= 1;
 if (f.corrupt_read == obj) bytes[0] ^= 1;
 return f.short_read == obj ? (ssize_t)size - 1 : (ssize_t)size;
}
int arx_guardian_initial_absent(int fd, enum arx_guardian_store_slot s)
{
 CHECK(object(fd) == STORE); if (call('a')) return -1;
 if (s == ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) return !f.terminal_exists;
 if (f.activation_mode && s == ARX_GUARDIAN_CANDIDATE_INSTALL_PF) return !f.candidate_stage_exists;
 if (s == ARX_GUARDIAN_ARMED_RECORD) return !f.pending;
 if (s == ARX_GUARDIAN_CANDIDATE_BASELINE) return !f.candidate_exists;
 CHECK(file(s) == f.stage_object || s == ARX_GUARDIAN_CANDIDATE_INSTALL_PF);
 return file(s) == f.stage_object ? !f.stage_exists : 1;
}
int arx_guardian_install_stage(int fd, enum arx_guardian_store_slot slot)
{
 int obj=file(slot); CHECK(object(fd) == STORE && (obj == f.stage_object || (f.activation_mode && obj == CANDIDATE_STAGE)));
 if(call('s') || (f.activation_mode && obj == CANDIDATE_STAGE ? f.candidate_stage_exists : f.stage_exists)) return -1;
 if(f.activation_mode && obj == CANDIDATE_STAGE) f.candidate_stage_exists=1;else f.stage_exists=1;
 f.info[STORE].ctime_nanoseconds++;return obtain(obj,1);
}
ssize_t arx_guardian_initial_write(int fd, const unsigned char *bytes, size_t size)
{
 int obj = object(fd);
 CHECK(f.fd[fd].writable && size < sizeof(f.stage));
 if (obj == f.stage_object || (f.activation_mode && obj == CANDIDATE_STAGE)) CHECK(size == stage_size(obj));
 else CHECK((obj == CANDIDATE && size == candidate_size) || (obj == ARMED && size == 368));
 if (call('W')) return -1;
 if (f.short_write) size--;
 memmove(obj == CANDIDATE ? candidate : obj == ARMED ? armed : stage_data(obj),bytes,size);
 f.info[obj].size = size; f.info[obj].ctime_nanoseconds++; return (ssize_t)size;
}
int arx_guardian_commit_file_sync(int fd)
{ int obj = object(fd); CHECK(obj == f.stage_object || obj == CANDIDATE || obj == ARMED || obj == CANDIDATE_STAGE || obj == TERMINAL); return call('Y') || obj == f.fail_file_sync_object ? -1 : 0; }
int arx_guardian_commit_directory_sync(int fd) { CHECK(object(fd) == STORE); if (call('Z') || f.fail_directory_sync) return -1; f.staged = 1; return 0; }
int arx_guardian_store_close(int fd)
{
 int obj = object(fd); CHECK(!f.fd[fd].closes); f.fd[fd].closes++;
 if (call('C') || obj == f.fail_close_object || (f.fail_close_objects & (1U << obj))) return -1;
 f.fd[fd].live = 0; return 0;
}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash k, const unsigned char *bytes, size_t size, unsigned char *digest)
{
 if (call('h') || f.bad_digest) return -1;
 const unsigned char *source, *identity;
 size_t n;
 if (k == ARX_GUARDIAN_INITIAL_POLICY_HASH) {
  if (size == 1133 && !memcmp(bytes,canonical_frame + 24,size)) { source = canonical_frame + 24; n = 1133; identity = canonical_record + 176; }
  else { source = canonical_candidate + 24; n = 1391; identity = confirmed + 176; }
 } else {
  CHECK(k == ARX_GUARDIAN_INITIAL_BUNDLE_HASH);
  if (size == frame_size && !memcmp(bytes,canonical_frame,size)) { source = canonical_frame; n = frame_size; identity = canonical_record + 208; }
  else { source = canonical_candidate; n = candidate_size; identity = confirmed + 208; }
 }
 if (size != n || memcmp(bytes,source,n)) return -1;
 memcpy(digest,identity,32);
 return 0;
}
int arx_guardian_install_program(void) { if (call('p')) return -1; return obtain(PROGRAM,0); }
int arx_guardian_install_program_same(int fd) { CHECK(object(fd) == PROGRAM); return call('P') || f.bad_program ? -1 : 0; }
pid_t arx_guardian_install_birth(int input, int program)
{
 int obj=object(input);size_t size=stage_size(obj);const unsigned char *source;
 CHECK((obj == f.stage_object || (f.activation_mode && (obj == STAGE || obj == CANDIDATE_STAGE))) &&
  !f.fd[input].writable && object(program)==PROGRAM && (!f.born || f.activation_mode));
 source=f.activation_mode ? (obj == CANDIDATE_STAGE ? canonical_candidate+24+1391+615 : canonical_frame+pf_offset) : selected_frame()+selected_offset();
 CHECK(f.staged && f.info[obj].size==size && !memcmp(stage_data(obj),source,size));
 for(int i=0;i<f.next;i++) CHECK(!f.fd[i].live || !f.fd[i].writable);
 if(call('F')) return -1;
 f.child_pid=f.activation_mode && f.birth_result>0 ? 4321+1111*f.born : f.birth_result;
 if(f.born<4) f.born_pids[f.born]=f.child_pid;
 f.born++;f.child_input=obj;
 if(f.child_pid>0) { f.child_live=1;f.reaped=0;f.signalled=0; }
 return f.child_pid;
}
int arx_guardian_install_clock(uint64_t *now) { if (call('t')) return -1; *now = f.time; f.time += 1000; return 0; }
int arx_guardian_install_pause(void) { return call('z'); }
int arx_guardian_install_wait(pid_t child, int *status)
{
 CHECK(child == f.child_pid && f.child_live && !f.reaped); f.waited++;
 if (call('w') || f.wait_result < 0) return -1;
 if (f.hang) return 0;
 f.child_live = 0; f.reaped = 1; *status = f.child_status;
 if(f.activation_mode && !f.child_status) { f.active_candidate=f.child_input == CANDIDATE_STAGE;f.active_version++;
  if(f.expire_activation && f.child_input==CANDIDATE_STAGE) f.watch_now=UINT64_C(120000000000); }
 return 1;
}
int arx_guardian_install_signal(pid_t child, int action)
{ CHECK(child == f.child_pid && f.child_live && action == f.signalled + 1 && f.waited); f.signalled++; return call('k') || f.unknown_signal ? -1 : 0; }
int arx_guardian_install_pf(void) { CHECK(f.reaped && !f.child_status); if (call('f')) return -1; return obtain(PF,0); }
int arx_guardian_install_running(int fd) { CHECK(object(fd) == PF); return call('v') || f.pf_stopped ? -1 : 0; }
int arx_guardian_install_states(int fd) { CHECK(object(fd) == PF && f.reaped && !f.child_status); f.flushes++; f.last_flush_birth=f.born; return call('x'); }
int arx_guardian_install_noanchors(int fd) { CHECK(object(fd) == PF); return call('A') || f.anchors ? -1 : 0; }
int arx_guardian_install_rules(int fd, uint32_t *ticket, uint32_t *count)
{
 CHECK(object(fd) == PF && f.last_flush_birth == f.born); if (call('T')) return -1;
 f.fd[fd].version = f.active_version; f.fd[fd].ticket = f.activation_mode ? 54+f.born : 55; *ticket = f.fd[fd].ticket; *count = active_count() + f.count_error; return 0;
}
int arx_guardian_install_rule(int fd, uint32_t ticket, uint32_t expected, uint32_t *number, unsigned char *label)
{
 CHECK(object(fd) == PF); if (call('r') || ticket != f.fd[fd].ticket || f.fd[fd].version != f.active_version) return -1;
 CHECK(expected == f.fd[fd].cursor);
 if (expected == active_count()) {
  if(f.fail_carry_eof && ++f.carry_eof_probes==f.fail_carry_eof) return -1;
  return 0;
 }
 *number = expected + f.bad_number; memcpy(label,(f.activation_mode ? f.active_candidate : f.pending == 2) ? candidate_labels[expected] : expected_labels[expected],64);
 if (f.bad_label) label[0] ^= 1;
 f.fd[fd].cursor++; return 1;
}
int arx_guardian_install_end(int fd, uint32_t ticket) { CHECK(object(fd) == PF && ticket == f.fd[fd].ticket); return call('E') || f.fail_end ? -1 : 0; }
/* Only the concrete job append's two fixed names are admitted by this fixture. */
int arx_guardian_initial_open(int fd, enum arx_guardian_store_slot s)
{
 int obj = file(s); CHECK(object(fd) == STORE && (obj == CANDIDATE || obj == ARMED));
 if (call('j') || (obj == CANDIDATE ? f.candidate_exists : f.pending)) return -1;
 if (obj == CANDIDATE) f.candidate_exists = 1; else f.pending = 1;
 f.info[obj].size = 0; f.info[STORE].ctime_nanoseconds++; return obtain(obj,1);
}
/* Test-only producer boundary. Actual production compile owns a real fixed
 * child/complete stream/zeroexit/reap; these callbacks perform no process work. */
int arx_guardian_compiler_current(void) { return call('q') || !f.compiler_ready || f.compiler_bad_current ? -1 : 0; }
const unsigned char *arx_guardian_compiler_output(size_t *size)
{
 if (call('g') || !f.compiler_ready || f.compiler_missing) { *size = 0; return NULL; }
 *size = f.compiler_noop ? frame_size : candidate_size;
 return f.compiler_noop ? canonical_frame : canonical_candidate;
}
int arx_guardian_compiler_release(void)
{ if (call('l') || !f.compiler_ready) return -1; f.compiler_ready = 0; f.compiler_released++; return 0; }
ssize_t arx_guardian_initial_input(unsigned char *p, size_t n) { (void)p; (void)n; CHECK(0); return -1; }
/* Terminal publication and watchdog/LAN boundaries are wholly in memory. */
int arx_guardian_commit_open(int fd)
{
 CHECK(object(fd)==STORE);if(call('k') || f.terminal_exists) return -1;
 f.terminal_exists=1;f.info[TERMINAL].size=0;f.info[STORE].ctime_nanoseconds++;
 if(f.delayed_settlement) f.watch_now=UINT64_C(500000000000);
 return obtain(TERMINAL,1);
}
ssize_t arx_guardian_commit_bytes(int fd,const unsigned char *p,size_t n)
{
 CHECK(object(fd)==TERMINAL && f.fd[fd].writable && n==368);
 if(call('d')) return -1;if(f.terminal_short)n--;memcpy(f.terminal,p,n);f.info[TERMINAL].size=n;return (ssize_t)n;
}
int arx_guardian_commit_publish(int fd)
{
 CHECK(object(fd)==STORE && f.terminal_exists);
 if(call('U') || f.fail_publish) return -1;
 memcpy(record,f.terminal,368);f.info[AUTHORITY]=f.info[TERMINAL];f.terminal_exists=0;f.info[STORE].ctime_nanoseconds++;
 if(f.terminal_bad_final) record[48]^=1;
 if(f.terminal_bad_map) f.active_version++;
 return f.ambiguous_publish ? -1 : 0;
}
int arx_guardian_period_read(int *p) { if(call('1')) return -1;*p=f.watch_period;return 0; }
int arx_guardian_auto_read(int *p) { if(call('2')) return -1;*p=f.watch_automatic;return 0; }
int arx_guardian_period_write(int p) { CHECK(p>=0);if(call('3') || (!p && f.fail_disarm)) return -1;f.watch_period=p;return 0; }
int arx_guardian_auto_write(int p) { CHECK(!p);if(call('4')) return -1;f.watch_automatic=p;return 0; }
int arx_guardian_clock(uint64_t *p) { if(call('5')) return -1;*p=f.watch_now;return 0; }
struct arx_guardian_lan_owner { struct arx_guardian_activation *activation;int consumed; };
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *a)
{ CHECK(a);return f.lan_retirement_unknown ? -1 : 0; }
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *l,struct arx_guardian_activation *a)
{ if(call('6') || !f.lan_allow || l->activation!=a || l->consumed) return -1;l->consumed=1;
 if(f.expire_on_consume) f.watch_now=UINT64_C(120000000000);return 0; }
int arx_guardian_lan_plan(int fd,uint32_t t,uint32_t n,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{
 CHECK(object(fd)==PF && t==f.fd[fd].ticket && n==37 && !memcmp(labels,candidate_labels,sizeof(candidate_labels)));
 f.plan_calls++;if(call('7') || f.plan_fail) return -1;memset(out,0,sizeof(*out));out->family=4;out->address[0]=192;out->address[2]=2;out->address[3]=1;
 out->port=443;memcpy(out->interface,"em1",4);out->ifindex=2;out->rule_count=37;out->management_count=1;out->management_rules[0]=28;return 0;
}
int arx_guardian_lan_ingress(int fd,uint32_t t,int accepted,const struct arx_guardian_lan_profile *profile)
{ CHECK(object(fd)==PF && t==f.fd[fd].ticket && profile->port==443);return call('8') || accepted!=88 ? -1 : 0; }
static struct arx_guardian_install_owner setup(int existing)
{
 struct arx_guardian_install_owner o;
 memset(&o,0,sizeof(o)); memset(&f,0,sizeof(f)); f.next = 3;
 o.boot.directory.phase = o.directory.phase = ARX_GUARDIAN_STORE_NEW;
 o.boot.pending.store = o.boot.pending.unresolved_file = o.authority.store = o.authority.unresolved_file = -1;
 for (int i = 0; i < 4; i++) o.boot.directory.descriptors[i] = o.directory.descriptors[i] = -1;
 for (int i = 0; i < ARX_INSTALL_FDS; i++) o.fd[i] = -1;
 for (int i = 0; i < OBJECTS; i++) {
  f.info[i].kind = i <= STORE ? ARX_GUARDIAN_STORE_DIRECTORY : ARX_GUARDIAN_STORE_REGULAR;
  f.info[i].mode = i == STORE ? 0700 : i <= STORE ? 0755 : 0600;
  f.info[i].device = 1; f.info[i].inode = (uint64_t)i + 100; f.info[i].links = i <= STORE ? 2 : 1;
 }
 f.info[AUTHORITY].size = f.info[ARMED].size = 368; f.info[VERIFIER].size = 104; f.info[BASELINE].size = frame_size;
 f.info[CANDIDATE].size = candidate_size; f.stage_object = STAGE;
 f.birth_result = 4321; f.active_version = 10; f.watch_automatic=1;
 f.low_object = f.bad_metadata = f.fail_close_object = f.fail_file_sync_object = -1;
 if (existing) { f.stage_exists = 1; f.info[STAGE].size = pf_size; memcpy(f.stage,frame + pf_offset,pf_size); }
 return o;
}
static struct arx_guardian_install_owner setup_pending(int choice, int existing)
{
 struct arx_guardian_install_owner o = setup(0);
 memcpy(record,choice == 3 ? recovered : choice == 2 ? confirmed : canonical_record,368);
 memcpy(armed,canonical_armed,368); memcpy(frame,canonical_frame,frame_size);
 memcpy(candidate,canonical_candidate,candidate_size);
 f.pending = choice; f.candidate_exists = 1; f.stage_object = choice == 2 ? CANDIDATE_STAGE : STAGE;
 if (existing) {
  f.stage_exists = 1; f.info[f.stage_object].size = selected_size();
  memcpy(f.stage,selected_frame() + selected_offset(),selected_size());
 }
 return o;
}
static void no_second_attempt(struct arx_guardian_install_owner *o)
{
 int calls = f.calls;
 CHECK(arx_guardian_install_initial(o) == -1 && f.calls == calls);
 CHECK(arx_guardian_install_boot(o) == -1 && f.calls == calls);
 CHECK(o->phase != ARX_GUARDIAN_INSTALL_MAPPED && !o->count);
 for (int i = 0; i < f.next; i++) CHECK(f.fd[i].closes <= 1);
}
static size_t literal(const char *path, unsigned char *p, size_t capacity)
{ FILE *file = fopen(path,"rb"); size_t n; CHECK(file); n = fread(p,1,capacity,file); CHECK(!ferror(file) && fgetc(file) == EOF && !fclose(file)); return n; }
static const struct arx_guardian_prepared_job *prepare_unarmed(struct arx_guardian_install_owner *o,struct arx_guardian_watchdog *w)
{
 unsigned char job[32],request[32],commit[32];
 memset(job,0x55,32);memset(request,0x66,32);memset(commit,0x77,32);
 memcpy(record,canonical_record,368);memcpy(frame,canonical_frame,frame_size);memcpy(candidate,canonical_candidate,candidate_size);
 *o=setup(0);f.activation_mode=1;
 CHECK(arx_guardian_install_initial(o)==0 && o->child==4321 && o->reaped);
 f.compiler_ready=1;
 const struct arx_guardian_prepared_job *p=arx_guardian_install_prepare_job(o,job,request,commit);CHECK(p);
 memset(w,0,sizeof(*w));
 return p;
}
static const struct arx_guardian_prepared_job *prepare_activation(struct arx_guardian_install_owner *o,struct arx_guardian_watchdog *w)
{
 const struct arx_guardian_prepared_job *p=prepare_unarmed(o,w);
 f.prearm=arx_guardian_activation_prepare(p,w);CHECK(f.prearm);
 CHECK(w->phase==ARX_GUARDIAN_NEW && !f.watch_period && f.born==1 && !o->ticket_open);
 int calls=f.calls;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && f.calls==calls);
 CHECK(arx_guardian_activation_prepare(p,w)==NULL && f.calls==calls);
 CHECK(arx_guardian_watchdog_arm(w,10,20)==0);
 return p;
}
static void prearm_cases(void)
{
 struct arx_guardian_install_owner o;struct arx_guardian_watchdog w;
 const struct arx_guardian_prepared_job *p;int calls;
 p=prepare_unarmed(&o,&w);
 CHECK(arx_guardian_watchdog_arm(&w,10,20)==0);calls=f.calls;
 CHECK(arx_guardian_activation_prepare(p,&w)==NULL && f.calls==calls && !f.candidate_stage_exists && f.born==1);
 for(int failure=0;failure<11;failure++) {
  p=prepare_unarmed(&o,&w);
  if(failure==0) f.short_write=1;
  if(failure==1) f.corrupt_read=CANDIDATE_STAGE;
  if(failure==2) f.fail_close_object=CANDIDATE_STAGE;
  if(failure==3) f.fail_file_sync_object=CANDIDATE_STAGE;
  if(failure==4) f.fail_directory_sync=1;
  if(failure==5) f.bad_program=1;
  if(failure==6) f.fail_end=1;
  if(failure==7) f.fail_close_object=PF;
  if(failure==8) f.stage[0]^=1;
  if(failure==9) f.bad_metadata=CANDIDATE;
  if(failure==10) f.stage_exists=0;
  calls=f.calls;
  CHECK(arx_guardian_activation_prepare(p,&w)==NULL && f.born==1 && !f.watch_period && w.phase!=ARX_GUARDIAN_ARMED);
  CHECK(!strpbrk(f.trace+calls,"12345"));
  calls=f.calls;
  CHECK(arx_guardian_activation_prepare(p,&w)==NULL && f.calls==calls);
  for(int fd=0;fd<f.next;fd++) CHECK(f.fd[fd].closes<=1);
 }
}
/* A successful terminal reply is not permission to forget the selected
 * original PF transaction. Verify live carry, one-shot attempt retirement and
 * separate whole-install shutdown through the real install consumer. */
static void settled_carry(struct arx_guardian_install_owner *o,
    struct arx_guardian_activation *a, int expected_pid)
{
 int calls, live=0;
 CHECK(o->phase==ARX_GUARDIAN_INSTALL_MAPPED && o->activation==NULL &&
     o->completed==a && o->selected_map!=NULL && o->selected_map!=o);
 CHECK(o->child==4321 && o->reaped && o->selected_map->child==expected_pid &&
     o->selected_map->reaped && !o->selected_map->status && o->selected_map->ticket_open &&
     !o->selected_map->ticket_end_attempted && o->directory.phase==ARX_GUARDIAN_STORE_OPEN);
 for(int fd=0;fd<f.next;fd++) if(f.fd[fd].live && f.fd[fd].object==PF) live++;
 CHECK(live==1 && arx_guardian_install_current(o)==0);
 calls=f.calls;CHECK(arx_guardian_activation_release(a)==-1 && f.calls==calls);
 CHECK(arx_guardian_install_release(o)==0 && o->phase==ARX_GUARDIAN_INSTALL_CLOSED);
 CHECK(!o->selected_map->ticket_open && o->selected_map->ticket_end_attempted &&
     o->selected_map->child==expected_pid && o->selected_map->reaped && o->child==4321);
 for(int fd=0;fd<f.next;fd++) CHECK(!f.fd[fd].live && f.fd[fd].closes<=1);
 calls=f.calls;CHECK(arx_guardian_install_release(o)==-1 && f.calls==calls);
}
static void activation_cases(void)
{
 struct arx_guardian_install_owner o;struct arx_guardian_watchdog w;
 const struct arx_guardian_prepared_job *p;struct arx_guardian_activation *a;
 struct arx_guardian_activation_binding binding;struct arx_guardian_lan_profile profile;
 struct arx_guardian_lan_owner lan;unsigned char credential[104],commit[32];int calls;
 memset(commit,0x88,32);
 p=prepare_activation(&o,&w);calls=f.calls;a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 CHECK(!strchr(f.trace+calls,'W') && !strchr(f.trace+calls,'s') &&
     !strchr(f.trace+calls,'Y') && !strchr(f.trace+calls,'Z') && !strchr(f.trace+calls,'E'));
 CHECK(f.born==2 && f.born_pids[0]==4321 && f.born_pids[1]==5432 && f.flushes==2);
 CHECK(o.child==4321 && o.reaped && !o.status && !o.ticket_open && o.fd[ARX_INSTALL_PROGRAM]>=3);
 CHECK(arx_guardian_install_release(&o)==-1); /* Borrowed live target cannot close. */
 CHECK(arx_guardian_activation_binding(a,&binding)==0 && binding.armed_sequence==1 && binding.protocol_version==1 && binding.original_deadline==UINT64_C(120000000000));
 CHECK(arx_guardian_activation_verifier_job(a)==NULL && arx_guardian_activation_pending(a)==NULL);
 CHECK(!memcmp(binding.candidate_revision,confirmed+176,32) && !memcmp(binding.candidate_bundle,confirmed+208,32));
 CHECK(arx_guardian_activation_lan_profile(a,&profile)==0 && profile.port==443);
 CHECK(arx_guardian_activation_lan_ingress(a,&profile,88)==0);
 CHECK(arx_guardian_activation_lan_ingress(a,&profile,89)==-1 && f.plan_calls==1);
 CHECK(arx_guardian_activation_administrator(a,credential)==0 && !memcmp(credential,administrator,104));
 lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;f.delayed_settlement=1;
 CHECK(arx_guardian_activation_confirm(a,&lan)==0 && lan.consumed);
 CHECK(!memcmp(record,confirmed,368) && w.phase==ARX_GUARDIAN_RELEASED && !f.watch_period);
 CHECK(w.admission_deadline==UINT64_C(120000000000) && f.watch_now==UINT64_C(500000000000));
 calls=f.calls;CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls);
 f.lan_retirement_unknown=1;calls=f.calls;
 CHECK(arx_guardian_activation_release(a)==-1 && f.calls==calls && o.phase==ARX_GUARDIAN_INSTALL_TERMINAL);
 f.lan_retirement_unknown=0;
 CHECK(arx_guardian_activation_release(a)==0);
 settled_carry(&o,a,5432);
 for(int fd=0;fd<f.next;fd++) CHECK(f.fd[fd].closes<=1);
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 f.watch_now=w.admission_deadline;
 CHECK(arx_guardian_activation_binding(a,&binding)==-1 && w.phase==ARX_GUARDIAN_RECOVERING);
 CHECK(arx_guardian_activation_recover(p,commit)==0 && !memcmp(record,recovered,368));
 CHECK(f.born==3 && f.born_pids[2]==6543 && f.flushes==3 && o.child==4321);
 CHECK(w.phase==ARX_GUARDIAN_RELEASED && w.admission_deadline==UINT64_C(120000000000));
 CHECK(arx_guardian_activation_release(a)==0);
 settled_carry(&o,a,6543);
 p=prepare_activation(&o,&w);f.expire_activation=1;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && w.phase==ARX_GUARDIAN_RECOVERING);
 CHECK(arx_guardian_activation_recover(p,commit)==0 && !memcmp(record,recovered,368));
 a=o.activation;CHECK(arx_guardian_activation_release(a)==0);
 settled_carry(&o,a,6543);
 p=prepare_activation(&o,&w);f.watch_now=w.admission_deadline;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && f.born==1 && o.activation && w.phase==ARX_GUARDIAN_RECOVERING);
 CHECK(arx_guardian_activation_recover(p,commit)==0 && f.born==2 && !memcmp(record,recovered,368));
 a=o.activation;CHECK(arx_guardian_activation_release(a)==0);
 settled_carry(&o,a,5432);
 p=prepare_unarmed(&o,&w);f.prearm=arx_guardian_activation_prepare(p,&w);CHECK(f.prearm);
 f.fail=f.calls+1;
 CHECK(arx_guardian_watchdog_arm(&w,10,20)==-1 && w.phase==ARX_GUARDIAN_UNSAFE && f.born==1);
 calls=f.calls;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && o.activation && f.calls==calls);
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;f.expire_on_consume=1;
 CHECK(arx_guardian_activation_confirm(a,&lan)==-1 && lan.consumed && !f.terminal_exists && w.phase==ARX_GUARDIAN_RECOVERING);
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 CHECK(arx_guardian_watchdog_admit(&w)==0);calls=f.calls;
 CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls && f.born==2);
 p=prepare_activation(&o,&w);w.phase=ARX_GUARDIAN_NEW;calls=f.calls;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && f.calls==calls && f.born==1);
 p=prepare_unarmed(&o,&w);f.fail_end=1;
 CHECK(arx_guardian_activation_prepare(p,&w)==NULL && f.born==1 && w.phase==ARX_GUARDIAN_UNSAFE && !f.watch_period);
 calls=f.calls;CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls);
 p=prepare_activation(&o,&w);f.wait_result=-1;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && f.born==2 && !f.reaped && w.phase==ARX_GUARDIAN_UNSAFE && o.reaped);
 calls=f.calls;CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls && f.born==2);
 p=prepare_activation(&o,&w);f.child_status=1;
 CHECK(arx_guardian_activation_begin(f.prearm)==NULL && w.phase==ARX_GUARDIAN_ARMED && f.born==2);
 f.child_status=0;
 CHECK(arx_guardian_activation_recover(p,commit)==0 && !memcmp(record,recovered,368) && f.born==3 && f.flushes==2);
 a=o.activation;CHECK(arx_guardian_activation_release(a)==0);
 settled_carry(&o,a,6543);
 for(int failure=0;failure<4;failure++) {
  p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
  lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=failure!=0;
  if(failure==1) f.fail_publish=1;
  if(failure==2) f.fail_disarm=1;
  if(failure==3) f.watch_now=w.admission_deadline;
  CHECK(arx_guardian_activation_confirm(a,&lan)==-1);
  if(failure==0) CHECK(w.phase==ARX_GUARDIAN_ARMED && !lan.consumed && !f.terminal_exists);
  if(failure==1 || failure==2) {
   CHECK(w.phase==ARX_GUARDIAN_UNSAFE);calls=f.calls;
   CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls);
   if(failure==2) CHECK(!memcmp(record,confirmed,368)); /* Durable head is not a reply/disarm proof. */
  }
  if(failure==3) CHECK(w.phase==ARX_GUARDIAN_RECOVERING && !f.terminal_exists && !lan.consumed);
 }
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 f.plan_fail=1;CHECK(arx_guardian_activation_lan_profile(a,&profile)==-1 && f.plan_calls==1);
 f.plan_fail=0;CHECK(arx_guardian_activation_lan_profile(a,&profile)==-1 && f.plan_calls==1 && !profile.family);
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 administrator[72]^=1;
 CHECK(arx_guardian_activation_administrator(a,credential)==-1 && w.phase==ARX_GUARDIAN_UNSAFE);
 administrator[72]^=1;
 /* These controls exercise the actual NEW same-store terminal writer, not the
  * earlier detached commit fixture. Mutation+error is never rollback proof. */
 for(int failure=0;failure<6;failure++) {
  p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
  lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;
  if(failure==0) f.terminal_short=1;
  if(failure==1) f.terminal_bad_read=1;
  if(failure==2) f.fail_close_object=TERMINAL;
  if(failure==3) f.terminal_bad_final=1;
  if(failure==4) f.terminal_bad_map=1;
  if(failure==5) f.ambiguous_publish=1;
  CHECK(arx_guardian_activation_confirm(a,&lan)==-1 && w.phase==ARX_GUARDIAN_UNSAFE && f.watch_period==10);
  if(failure==5) CHECK(!memcmp(record,confirmed,368));
  calls=f.calls;
  CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls && f.born==2);
  CHECK(arx_guardian_activation_release(a)==-1 && f.calls==calls);
  for(int fd=0;fd<f.next;fd++) CHECK(f.fd[fd].closes<=1);
 }
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 f.watch_now=w.admission_deadline;f.terminal_short=1;
 CHECK(arx_guardian_activation_recover(p,commit)==-1 && w.phase==ARX_GUARDIAN_UNSAFE && f.born==3 && f.watch_period==10);
 for(int failure=0;failure<2;failure++) {
  p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
  if(failure==0) f.fail_end=1;else f.fail_close_object=PROGRAM;
  CHECK(arx_guardian_activation_recover(p,commit)==-1 && w.phase==ARX_GUARDIAN_UNSAFE && f.born==2);
  calls=f.calls;CHECK(arx_guardian_activation_recover(p,commit)==-1 && f.calls==calls);
 }
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;
 CHECK(arx_guardian_activation_confirm(a,&lan)==0);
 f.fail_close_objects=(1U<<PF)|(1U<<PROGRAM);
 CHECK(arx_guardian_activation_release(a)==-1 && o.activation==a);
 calls=f.calls;CHECK(arx_guardian_activation_release(a)==-1 && f.calls==calls);
 for(int fd=0;fd<f.next;fd++) CHECK(f.fd[fd].closes<=1);
 /* A caller-selected map address is not one of the retained actual loads. */
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;
 CHECK(arx_guardian_activation_confirm(a,&lan)==0 && arx_guardian_activation_release(a)==0);
 o.selected_map=&o;calls=f.calls;
 CHECK(arx_guardian_install_current(&o)==-1 && f.calls==calls &&
     o.phase==ARX_GUARDIAN_INSTALL_UNSAFE);
 /* Fail only the final corroboration after the actual map was handed over.
  * It must remain retained and UNSAFE, rather than undoing known settlement. */
 p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
 lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;
 CHECK(arx_guardian_activation_confirm(a,&lan)==0);
 f.fail_carry_eof=2;f.carry_eof_probes=0;
 CHECK(arx_guardian_activation_release(a)==-1 && f.carry_eof_probes==2 &&
     o.phase==ARX_GUARDIAN_INSTALL_UNSAFE && o.activation==NULL &&
     o.completed==a && o.selected_map && o.selected_map->child==5432 &&
     o.selected_map->ticket_open && w.phase==ARX_GUARDIAN_RELEASED);
 calls=f.calls;CHECK(arx_guardian_activation_release(a)==-1 && f.calls==calls && f.born==2);
 f.fail_carry_eof=0;
 CHECK(arx_guardian_install_release(&o)==0 && o.selected_map->child==5432 && o.child==4321);
 /* Unknown selected XEND or close is retained; a repeated whole shutdown
  * performs no second end/close, and original store ownership remains. */
 for(int failure=0;failure<2;failure++) {
  p=prepare_activation(&o,&w);a=arx_guardian_activation_begin(f.prearm);CHECK(a);
  lan=(struct arx_guardian_lan_owner){a,0};f.lan_allow=1;
  CHECK(arx_guardian_activation_confirm(a,&lan)==0 && arx_guardian_activation_release(a)==0);
  int selected_fd=o.selected_map->fd[ARX_INSTALL_PF];
  uint32_t original_ticket=o.selected_map->ticket;
  if(!failure) f.fail_end=1;else f.fail_close_object=PF;
  CHECK(arx_guardian_install_release(&o)==-1 && o.phase==ARX_GUARDIAN_INSTALL_UNSAFE &&
      o.selected_map->child==5432 && o.selected_map->reaped &&
      o.selected_map->ticket==original_ticket && o.selected_map->ticket_end_attempted &&
      f.fd[selected_fd].closes==1 && o.directory.phase==ARX_GUARDIAN_STORE_OPEN);
  if(failure) CHECK(o.selected_map->fd[ARX_INSTALL_PF]==selected_fd &&
      (o.selected_map->close_attempted&(1U<<ARX_INSTALL_PF)));
  else CHECK(o.selected_map->ticket_open);
  calls=f.calls;CHECK(arx_guardian_install_release(&o)==-1 && f.calls==calls);
 }
}

int main(void)
{
 struct arx_guardian_install_owner o;
 int calls, i, successful_calls;
 frame_size = literal("internal/policycompiler/testdata/initial-baseline.bin",frame,sizeof(frame));
 CHECK(frame_size == 9961 && literal("internal/policycompiler/testdata/initial-record.bin",record,sizeof(record)) == 368);
 CHECK(literal("internal/adminverifier/testdata/enrollment.bin",administrator,sizeof(administrator)) == 104);
 memcpy(canonical_frame,frame,frame_size); memcpy(canonical_record,record,sizeof(record));
 candidate_size = literal("native/guardian/tests/testdata/pending-candidate.bin",candidate,sizeof(candidate));
 CHECK(candidate_size == 11288);
 CHECK(literal("native/guardian/tests/testdata/pending-armed.bin",armed,sizeof(armed)) == 368);
 CHECK(literal("native/guardian/tests/testdata/pending-confirmed.bin",confirmed,sizeof(confirmed)) == 368);
 CHECK(literal("native/guardian/tests/testdata/pending-recovered.bin",recovered,sizeof(recovered)) == 368);
 memcpy(canonical_candidate,candidate,candidate_size); memcpy(canonical_armed,armed,sizeof(armed));
 pf_offset = 24 + 1133 + 615; pf_size = 5495;
 o = setup(0);
 if (arx_guardian_installed_admission()) {
  CHECK(arx_guardian_install_initial(&o) == -1 && !f.calls && o.phase == ARX_GUARDIAN_INSTALL_NEW);
  CHECK(arx_guardian_install_current(&o) == -1 && !f.calls);
  CHECK(arx_guardian_install_boot(&o) == -1 && !f.calls);
  struct arx_guardian_activation_binding binding;
  struct arx_guardian_lan_profile profile;unsigned char bytes[104];
  CHECK(arx_guardian_activation_prepare(NULL,NULL)==NULL && !f.calls);
  CHECK(arx_guardian_activation_begin(NULL)==NULL && !f.calls);
  CHECK(arx_guardian_activation_binding(NULL,&binding)==-1 && !f.calls && !binding.original_deadline);
  CHECK(arx_guardian_activation_administrator(NULL,bytes)==-1 && !f.calls);
  CHECK(arx_guardian_activation_lan_profile(NULL,&profile)==-1 && !f.calls && !profile.family);
  CHECK(arx_guardian_activation_lan_ingress(NULL,NULL,88)==-1 && !f.calls);
  CHECK(arx_guardian_activation_confirm(NULL,NULL)==-1 && !f.calls);
  CHECK(arx_guardian_activation_recover(NULL,bytes)==-1 && !f.calls);
  CHECK(arx_guardian_activation_release(NULL)==-1 && !f.calls);return 0;
 }
 CHECK(arx_guardian_install_initial(&o) == 0 && o.phase == ARX_GUARDIAN_INSTALL_MAPPED && o.count == 35);
 CHECK(o.child == 4321 && o.reaped && !o.status && f.flushes == 1 && !memcmp(o.labels,expected_labels,sizeof(expected_labels)));
 successful_calls = f.calls;
 CHECK(arx_guardian_install_current(&o) == 0);
 CHECK(arx_guardian_install_release(&o) == 0 && o.phase == ARX_GUARDIAN_INSTALL_CLOSED); no_second_attempt(&o);
 /* Actual body failure at every observed syscall boundary. No duplicated state
  * machine supplies expected success; all positives require independent bytes. */
 for (i = 1; i <= successful_calls; i++) {
  o = setup(0); f.fail = i;
  CHECK(arx_guardian_install_initial(&o) == -1); no_second_attempt(&o);
 }
 { unsigned char retained[12000]; struct arx_guardian_store_metadata retained_info;
  o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0);
  memcpy(retained,f.stage,pf_size); retained_info = f.info[STAGE];
  CHECK(arx_guardian_install_release(&o) == 0);
  /* New clean boot/sole-owner premise is independent of retained file DATA. */
  o = setup(1); memcpy(f.stage,retained,pf_size); f.info[STAGE] = retained_info;
  CHECK(arx_guardian_install_initial(&o) == 0 && !strchr(f.trace,'W') && f.born == 1);
  CHECK(arx_guardian_install_release(&o) == 0); no_second_attempt(&o);
 }
 for (i = 0; i < 6; i++) {
  o = setup(1);
  if (i == 0) f.info[STAGE].size--;
  if (i == 1) f.info[STAGE].size++;
  if (i == 2) f.stage[0] ^= 1;
  if (i == 3) f.info[STAGE].owner = 1;
  if (i == 4) f.info[STAGE].links = 2;
  if (i == 5) f.info[STAGE].mode = 0644;
  CHECK(arx_guardian_install_initial(&o) == -1 && !f.born && !strchr(f.trace,'W')); no_second_attempt(&o);
 }
 for (int obj = VERIFIER; obj <= STAGE; obj++) for (i = 0; i < 8; i++) {
  o = setup(0); f.bad_metadata = obj; f.bad_metadata_field = i;
  CHECK(arx_guardian_install_initial(&o) == -1 && !f.born); no_second_attempt(&o);
 }
 for (i = 0; i < 4; i++) {
  o = setup(0);
  if (i == 0) record[47] = 1;
  if (i == 1) record[274] = 'x';
  if (i == 2) { record[144] ^= 1; record[208] ^= 1; }
  if (i == 3) frame[pf_offset + 10] ^= 1;
  CHECK(arx_guardian_install_initial(&o) == -1 && !f.born); no_second_attempt(&o);
  memcpy(record,canonical_record,sizeof(record)); memcpy(frame,canonical_frame,frame_size);
 }
 for (i = 0; i < 17; i++) {
  o = setup(0);
  if (i == 0) f.bad_header = 1;
  if (i == 1) f.bad_digest = 1;
  if (i == 2) f.short_write = 1;
  if (i == 3) f.short_read = STAGE;
  if (i == 4) f.corrupt_read = STAGE;
  if (i == 5) f.bad_program = 1;
  if (i == 6) f.birth_result = -1;
  if (i == 7) f.birth_result = 0;
  if (i == 8) f.wait_result = -1;
  if (i == 9) f.child_status = 1;
  if (i == 10) f.bad_label = 1;
  if (i == 11) f.bad_number = 1;
  if (i == 12) f.count_error = 1;
  if (i == 13) f.anchors = 1;
  if (i == 14) f.changed_authority = 1;
  if (i == 15) f.pf_stopped = 1;
  if (i == 16) f.full_header_drift = 1;
  CHECK(arx_guardian_install_initial(&o) == -1); no_second_attempt(&o);
  if (i <= 5 || i == 16) CHECK(!f.born);
  if (i == 7) CHECK(o.birth_uncertain && o.fd[ARX_INSTALL_INPUT] >= 3);
  if (i == 8) CHECK(o.child == 4321 && !o.reaped && o.fd[ARX_INSTALL_INPUT] >= 3 && !f.signalled);
 }
 o = setup(0); f.hang = 1;
 CHECK(arx_guardian_install_initial(&o) == -1 && !o.reaped && f.signalled == 2 && !f.flushes); no_second_attempt(&o);
 calls = f.calls; CHECK(arx_guardian_install_release(&o) == -1 && f.calls == calls);
 o = setup(0); f.hang = 1; f.unknown_signal = 1;
 CHECK(arx_guardian_install_initial(&o) == -1 && !o.reaped && f.signalled == 1 && !f.flushes); no_second_attempt(&o);
 o = setup(0); o.child = 4321;
 CHECK(arx_guardian_install_initial(&o) == -1 && !f.calls); /* No imported PID. */
 for (int obj = BASELINE; obj <= PF; obj++) for (int low = 0; low < 3; low++) {
  o = setup(0); f.low_object = obj; f.low_fd = low;
  CHECK(arx_guardian_install_initial(&o) == -1 && f.fd[low].closes == 1); no_second_attempt(&o);
 }
 o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0);
 f.active_version++;
 CHECK(arx_guardian_install_current(&o) == -1 && o.phase == ARX_GUARDIAN_INSTALL_UNSAFE && !o.count);
 CHECK(arx_guardian_install_release(&o) == 0); no_second_attempt(&o);
 o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0);
 o.ticket ^= 1;
 CHECK(arx_guardian_install_current(&o) == -1 && !o.count); /* No crosswired ticket. */
 for (i = 0; i < 3; i++) {
  o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0);
  if (i == 0) f.fail_close_object = PF;
  if (i == 1) f.fail_close_object = STAGE;
  if (i == 2) f.fail_close_object = STORE;
  CHECK(arx_guardian_install_release(&o) == -1 && o.phase == ARX_GUARDIAN_INSTALL_UNSAFE && !o.count);
  calls = f.calls; CHECK(arx_guardian_install_release(&o) == -1 && f.calls == calls);
 }
 /* Distinct independent IPv6 policy, actual armed/head reader and same loader.
  * No fixture byte or synthetic child result issues native admission. */
 for (int choice = 1; choice <= 3; choice++) {
  o = setup_pending(choice,0);
  CHECK(arx_guardian_install_initial(&o) == -1 && !f.born); no_second_attempt(&o);
  o = setup_pending(choice,0);
  CHECK(arx_guardian_install_boot(&o) == 0 && o.count == selected_count() && f.flushes == 1);
  CHECK(o.selected.choice == (choice == 3 ? ARX_GUARDIAN_RECOVERY_RECOVERED : choice == 1 ? ARX_GUARDIAN_RECOVERY_PREVIOUS : ARX_GUARDIAN_RECOVERY_CANDIDATE));
  CHECK(o.stage_slot == (choice == 2 ? ARX_GUARDIAN_CANDIDATE_INSTALL_PF : ARX_GUARDIAN_INITIAL_INSTALL_PF));
  successful_calls = f.calls;
  CHECK(arx_guardian_install_current(&o) == 0 && arx_guardian_install_release(&o) == 0); no_second_attempt(&o);
  for (i = 1; i <= successful_calls; i++) {
   o = setup_pending(choice,0); f.fail = i;
   CHECK(arx_guardian_install_boot(&o) == -1); no_second_attempt(&o);
  }
  o = setup_pending(choice,1);
  CHECK(arx_guardian_install_boot(&o) == 0 && !strchr(f.trace,'W'));
  CHECK(arx_guardian_install_release(&o) == 0); no_second_attempt(&o);
  for (i = 0; i < 11; i++) {
   o = setup_pending(choice,0);
   if (i == 0) armed[80] ^= 1;
   if (i == 1) armed[47] = 2;
   if (i == 2) record[47] = 3;
   if (i == 3) armed[240] ^= 1;
   if (i == 4) frame[pf_offset + 10] ^= 1;
   if (i == 5) candidate[24 + 1391 + 615 + 10] ^= 1;
   if (i == 6) f.changed_armed = 1;
   if (i == 7) f.changed_authority = 1;
   if (i == 8) f.bad_metadata = ARMED;
   if (i == 9) f.bad_metadata = BASELINE;
   if (i == 10) f.bad_metadata = CANDIDATE;
   if (choice != 2 && (i == 5 || i == 10)) continue; /* Candidate is not selected. */
   CHECK(arx_guardian_install_boot(&o) == -1); no_second_attempt(&o);
   if (i != 6 && i != 7) CHECK(!f.born);
  }
  o = setup_pending(choice,0); CHECK(arx_guardian_install_boot(&o) == 0);
  armed[304] ^= 1;
  CHECK(arx_guardian_install_current(&o) == -1 && !o.count);
  CHECK(arx_guardian_install_release(&o) == 0); no_second_attempt(&o);
  o = setup_pending(choice,0); f.birth_result = 0;
  CHECK(arx_guardian_install_boot(&o) == -1 && o.birth_uncertain && o.fd[ARX_INSTALL_INPUT] >= 3); no_second_attempt(&o);
  o = setup_pending(choice,0); f.wait_result = -1;
  CHECK(arx_guardian_install_boot(&o) == -1 && !o.reaped && !f.flushes); no_second_attempt(&o);
 }
 memcpy(record,recovered,368);
 o = setup(0); /* RF cannot become INITIAL when armed.record is absent. */
 CHECK(arx_guardian_install_boot(&o) == -1 && !f.born); no_second_attempt(&o);
 /* Real prepare body consumes only the intercepted fixed producer DATA API,
  * durably copies the independent candidate, then publishes exact first job. */
 {
  const struct arx_guardian_prepared_job *prepared;
  unsigned char job[32], request[32], commit[32];
  memset(job,0x55,32); memset(request,0x66,32); memset(commit,0x77,32);
  memcpy(record,canonical_record,368); memcpy(frame,canonical_frame,frame_size);
  o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0); f.compiler_ready = 1;
  calls = f.calls;
  prepared = arx_guardian_install_prepare_job(&o,job,request,commit);
  CHECK(prepared && o.phase == ARX_GUARDIAN_INSTALL_PREPARED && f.compiler_released == 1);
  CHECK(o.selected.choice == ARX_GUARDIAN_RECOVERY_PREVIOUS && o.count == 35 && f.flushes == 1 && f.born == 1);
  CHECK(f.candidate_exists && !memcmp(candidate,canonical_candidate,candidate_size));
  CHECK(!memcmp(armed,canonical_armed,368) && !memcmp(record,canonical_record,368));
  successful_calls = f.calls - calls;
  CHECK(arx_guardian_install_preparation_current(prepared) == 0);
  { int n = f.calls; CHECK(arx_guardian_install_prepare_job(&o,job,request,commit) == NULL && f.calls == n); }
  CHECK(arx_guardian_install_release(&o) == 0 && arx_guardian_install_preparation_current(prepared) == -1);
  no_second_attempt(&o);
  for (i = 1; i <= successful_calls; i++) {
   memcpy(record,canonical_record,368); memcpy(frame,canonical_frame,frame_size);
   o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0); f.compiler_ready = 1; f.fail = f.calls + i;
   CHECK(arx_guardian_install_prepare_job(&o,job,request,commit) == NULL && o.phase == ARX_GUARDIAN_INSTALL_UNSAFE && !o.count);
   { int n = f.calls; CHECK(arx_guardian_install_prepare_job(&o,job,request,commit) == NULL && f.calls == n); }
   CHECK(f.born == 1 && f.flushes == 1); /* Preparation never reloads or arms. */
   for (int fd = 0; fd < f.next; fd++) CHECK(f.fd[fd].closes <= 1);
  }
  for (i = 0; i < 9; i++) {
   unsigned char bad_job[32], bad_request[32], bad_commit[32];
   memcpy(bad_job,job,32); memcpy(bad_request,request,32); memcpy(bad_commit,commit,32);
   memcpy(record,canonical_record,368); memcpy(frame,canonical_frame,frame_size);
   o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0); f.compiler_ready = 1;
   if (i == 0) memset(bad_job,0,32);
   if (i == 1) memcpy(bad_job,canonical_record + 48,32);
   if (i == 2) memcpy(bad_request,bad_job,32);
   if (i == 3) memcpy(bad_commit,canonical_record + 336,32);
   if (i == 4) f.compiler_bad_current = 1;
   if (i == 5) f.compiler_missing = 1;
   if (i == 6) f.compiler_noop = 1;
   if (i == 7) f.candidate_exists = 1;
   if (i == 8) f.info[STORE].ctime_nanoseconds++; /* Unowned drift never refreshes. */
   CHECK(arx_guardian_install_prepare_job(&o,bad_job,bad_request,bad_commit) == NULL && !f.pending);
   CHECK(f.born == 1 && f.flushes == 1);
  }
  for (i = 0; i < 3; i++) {
   memcpy(record,canonical_record,368); memcpy(frame,canonical_frame,frame_size);
   o = setup(0); CHECK(arx_guardian_install_initial(&o) == 0); f.compiler_ready = 1;
   prepared = arx_guardian_install_prepare_job(&o,job,request,commit); CHECK(prepared);
   if (i == 0) f.info[CANDIDATE].inode++;
   if (i == 1) armed[304] ^= 1;
   if (i == 2) f.active_version++;
   CHECK(arx_guardian_install_preparation_current(prepared) == -1 && !o.count);
  }
 }
 prearm_cases();
 activation_cases();
 return 0;
}
