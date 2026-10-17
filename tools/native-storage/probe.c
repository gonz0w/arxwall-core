/* SPDX-License-Identifier: BSD-3-Clause
 * Fixed disposable scratch experiment. Not a journal, guardian or PF helper.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CAP 64
static const char OLD[] = "ARXWALL-STORAGE-EXPERIMENT-V1\nold\n";
static const char CANDIDATE[] = "ARXWALL-STORAGE-EXPERIMENT-V1\ncandidate\n";
static const char *stages[] = {"partial-write", "file-synced", "renamed", "directory-synced"};
static pid_t owned;
static int directory;

static void cleanup(void) {
 if (owned > 0) {
  (void)kill(owned, SIGKILL);
  while (waitpid(owned, NULL, 0) < 0 && errno == EINTR) {}
  owned = 0;
 }
}
static void check(int ok, int line) {
 if (!ok) { cleanup(); fprintf(stderr, "storage experiment assertion line %d\n", line); exit(1); }
}
#define require(ok) check((ok), __LINE__)
static long long now(void) {
 struct timespec t;
 require(!clock_gettime(CLOCK_MONOTONIC, &t));
 return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void write_all(int fd, const void *data, size_t size) {
 const unsigned char *p = data;
 while (size) {
  ssize_t n = write(fd, p, size);
  if (n < 0 && errno == EINTR) continue;
  require(n > 0); p += n; size -= (size_t)n;
 }
}
static void put(const char *name, const void *data, size_t size) {
 int fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
 require(fd >= 0); write_all(fd, data, size); require(!close(fd));
}
/* Bounded two-value research reader, NOT a future journal wire format. */
static int read_record(const char *name, unsigned char out[CAP], size_t *size) {
 struct stat st;
 int fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
 if (fd < 0) return 0;
 int valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 65534 &&
     (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
     (st.st_size == (off_t)strlen(OLD) || st.st_size == (off_t)strlen(CANDIDATE));
 size_t used = 0;
 if (valid) {
  for (;;) {
   ssize_t n = read(fd, out + used, CAP - used);
   if (n < 0 && errno == EINTR) continue;
   if (n < 0) { valid = 0; break; }
   if (!n) break;
   used += (size_t)n;
   if (used == CAP) { valid = 0; break; }
  }
  valid = valid && used == (size_t)st.st_size &&
      ((used == strlen(OLD) && !memcmp(out, OLD, used)) ||
       (used == strlen(CANDIDATE) && !memcmp(out, CANDIDATE, used)));
 }
 if (close(fd)) valid = 0;
 *size = used;
 return valid;
}
static void observe(const char *expected, unsigned char bytes[CAP], size_t *size) {
 require(read_record("confirmed", bytes, size) && *size == strlen(expected) &&
     !memcmp(bytes, expected, *size));
}
static void hex(const unsigned char *bytes, size_t size) {
 for (size_t i = 0; i < size; i++) printf("%02x", bytes[i]);
}
static void publish(const char *record, int stop_stage) {
 int fd = openat(directory, "pending", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
 require(fd >= 0);
 if (stop_stage == 0) {
  write_all(fd, record, strlen(record) / 2);
  require(!raise(SIGSTOP));
 }
 write_all(fd, record, strlen(record));
 require(!fsync(fd));
 if (stop_stage == 1) require(!raise(SIGSTOP));
 require(!close(fd));
 require(!renameat(directory, "pending", directory, "confirmed"));
 if (stop_stage == 2) require(!raise(SIGSTOP));
 require(!fsync(directory));
 if (stop_stage == 3) require(!raise(SIGSTOP));
}
static int wait_owned(int flags) {
 int status = 0;
 long long deadline = now() + 3000;
 for (;;) {
  pid_t got = waitpid(owned, &status, flags | WNOHANG);
  if (got < 0 && errno == EINTR) continue;
  require(got >= 0);
  if (got == owned) {
   /* A reaped PID is no longer ours to signal, including unexpected exits. */
   if (WIFEXITED(status) || WIFSIGNALED(status)) owned = 0;
   return status;
  }
  require(now() < deadline);
  struct timespec delay = {0, 10000000};
  require(!nanosleep(&delay, NULL) || errno == EINTR);
 }
}
static void reap_exit(void) {
 int status = wait_owned(0);
 require(WIFEXITED(status) && WEXITSTATUS(status) == 0);
 owned = 0;
}
static void checkpoints(void) {
 printf("\"checkpoints\":[");
 for (int stage = 0; stage < 4; stage++) {
  publish(OLD, -1);
  owned = fork(); require(owned >= 0);
  if (!owned) { publish(CANDIDATE, stage); _exit(0); }
  pid_t child = owned;
  int status = wait_owned(WUNTRACED);
  require(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
  unsigned char before[CAP], after[CAP]; size_t a = 0, b = 0;
  observe(stage < 2 ? OLD : CANDIDATE, before, &a);
  require(!kill(child, SIGKILL));
  status = wait_owned(0);
  require(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  require(!owned && waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD);
  owned = 0;
  observe(stage < 2 ? OLD : CANDIDATE, after, &b);
  require(a == b && !memcmp(before, after, a));
  if (stage < 2) {
   unsigned char pending[CAP]; size_t length = 0;
   int valid = read_record("pending", pending, &length);
   require(valid == (stage == 1));
   require(!unlinkat(directory, "pending", 0));
  }
  printf("%s{\"stage\":\"%s\",\"before_kill_hex\":\"", stage ? "," : "", stages[stage]);
  hex(before, a); printf("\",\"after_kill_hex\":\""); hex(after, b);
  printf("\",\"stopped_sigstop\":true,\"killed_sigkill\":true,\"reaped\":true}");
 }
 printf("],");
}
static void reader_refusals(void) {
 unsigned char bytes[CAP], bad[CAP + 1]; size_t size = 0;
 require(!read_record("missing", bytes, &size));
 put("bad", OLD, 7); require(!read_record("bad", bytes, &size));
 require(!unlinkat(directory, "bad", 0));
 memcpy(bad, OLD, strlen(OLD)); bad[0] = '!';
 put("bad", bad, strlen(OLD)); require(!read_record("bad", bytes, &size));
 require(!unlinkat(directory, "bad", 0));
 memset(bad, 'x', sizeof(bad)); put("bad", bad, sizeof(bad));
 require(!read_record("bad", bytes, &size)); require(!unlinkat(directory, "bad", 0));
 put("bad", OLD, strlen(OLD));
 require(!fchmodat(directory, "bad", 0644, 0));
 require(!read_record("bad", bytes, &size)); require(!unlinkat(directory, "bad", 0));
 put("bad", OLD, strlen(OLD));
 require(!linkat(directory, "bad", directory, "second-link", 0));
 require(!read_record("bad", bytes, &size));
 require(!unlinkat(directory, "bad", 0) && !unlinkat(directory, "second-link", 0));
 require(!symlinkat("confirmed", directory, "bad"));
 require(!read_record("bad", bytes, &size)); require(!unlinkat(directory, "bad", 0));
 require(!mkfifo("bad", 0600)); require(!read_record("bad", bytes, &size));
 require(!unlinkat(directory, "bad", 0));
 require(!mkdirat(directory, "bad", 0700)); require(!read_record("bad", bytes, &size));
 require(!unlinkat(directory, "bad", AT_REMOVEDIR));
 require(!read_record("foreign", bytes, &size));
 require(!unlinkat(directory, "foreign", 0));
 printf("\"reader_refusals\":10,");
}
static void failed_operations(void) {
 unsigned char before[CAP], after[CAP]; size_t a = 0, b = 0;
 observe(CANDIDATE, before, &a);
 errno = 0; require(fsync(-1) == -1 && errno == EBADF);
 errno = 0;
 require(renameat(directory, "missing", directory, "confirmed") == -1 && errno == ENOENT);
 require(!mkdirat(directory, "unwritable", 0500));
 int sub = openat(directory, "unwritable", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
 require(sub >= 0);
 errno = 0;
 int fd = openat(sub, "pending", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
 require(fd == -1 && errno == EACCES);
 require(!close(sub) && !unlinkat(directory, "unwritable", AT_REMOVEDIR));
 observe(CANDIDATE, after, &b); require(a == b && !memcmp(before, after, a));
 printf("\"invalid_fsync_ebadf\":true,\"missing_rename_enoent\":true,\"unwritable_create_eacces\":true,");
}
static void lock_controls(void) {
 put("lock", OLD, strlen(OLD));
 int held = openat(directory, "lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
 require(held >= 0 && !flock(held, LOCK_EX | LOCK_NB));
 owned = fork(); require(owned >= 0);
 if (!owned) {
  require(!close(held));
  int other = openat(directory, "lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
  require(other >= 0); errno = 0;
  require(flock(other, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK);
  require(!close(other)); _exit(0);
 }
 reap_exit();
 require(!renameat(directory, "lock", directory, "retired-lock"));
 put("lock", OLD, strlen(OLD));
 struct stat original, replacement;
 require(!fstat(held, &original) && !fstatat(directory, "lock", &replacement, AT_SYMLINK_NOFOLLOW));
 require(original.st_dev == replacement.st_dev && original.st_ino != replacement.st_ino);
 owned = fork(); require(owned >= 0);
 if (!owned) {
  require(!close(held));
  int other = openat(directory, "lock", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
  require(other >= 0 && !flock(other, LOCK_EX | LOCK_NB));
  require(!close(other)); _exit(0);
 }
 reap_exit();
 require(!close(held));
 require(!unlinkat(directory, "lock", 0) && !unlinkat(directory, "retired-lock", 0));
 printf("\"same_inode_lock_denies\":true,\"replacement_inode_lock_succeeds\":true,");
}
static void early_exit_control(void) {
 owned = fork(); require(owned >= 0);
 if (!owned) _exit(71);
 pid_t child = owned;
 int status = wait_owned(0);
 require(!owned && WIFEXITED(status) && WEXITSTATUS(status) == 71);
 require(waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD);
 printf("\"early_exit_reaped\":true,");
}
int main(int argc, char **argv) {
 (void)argv;
 if (argc != 1 || getuid() != 0 || geteuid() != 0) return 1;
 closefrom(3);
 require(!setgroups(0, NULL) && !setresgid(65534, 65534, 65534) && !setresuid(65534, 65534, 65534));
 uid_t r, e, s; gid_t gr, ge, gs;
 require(!getresuid(&r, &e, &s) && !getresgid(&gr, &ge, &gs) &&
     r == 65534 && e == r && s == r && gr == r && ge == r && gs == r && !getgroups(0, NULL));
 require(!chdir("/home/arxwall-storage/scratch"));
 directory = open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
 struct stat st; struct statfs fs;
 require(directory >= 0 && !fstat(directory, &st) && S_ISDIR(st.st_mode) && st.st_uid == 65534 &&
     (st.st_mode & 07777) == 0700 && !fstatfs(directory, &fs) && !strcmp(fs.f_fstypename, "ffs"));
 int fdflags = fcntl(directory, F_GETFD);
 require(fdflags >= 0 && (fdflags & FD_CLOEXEC));
 printf("{\"version\":1,\"identity\":65534,\"supplementary_groups\":0,\"filesystem\":\"ffs\",");
 printf("\"block_size\":%llu,\"mount_flags\":%llu,", (unsigned long long)fs.f_bsize,
     (unsigned long long)fs.f_flags);
 checkpoints(); reader_refusals(); failed_operations(); lock_controls(); early_exit_control();
 DIR *entries = fdopendir(dup(directory)); require(entries != NULL);
 struct dirent *entry; int count = 0;
 errno = 0;
 while ((entry = readdir(entries)) != NULL) {
  if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
  require(!strcmp(entry->d_name, "confirmed")); count++;
 }
 require(!errno && !closedir(entries) && count == 1 && !close(directory));
 printf("\"remaining_entries\":1,\"owned_children_reaped\":true,\"power_loss_qualified\":false}\n");
 return 0;
}
