/* SPDX-License-Identifier: BSD-3-Clause
 * Fixed disposable guest CLOCK_REALTIME rollback and monotonic restoration.
 * No caller-selected time/path, host clock, securelevel change or product API.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ACTIVE "/home/arxwall-conformance/clock-owned"
#define RESTORED "/home/arxwall-conformance/clock-restored"
#define MAGIC UINT64_C(0x4158434c4f434b31)
#define SECOND INT64_C(1000000000)
#define STEP (600 * SECOND)
struct marker { uint64_t magic; struct timespec wall, monotonic; };
static int valid_time(struct timespec t) {
 return t.tv_sec >= 0 && t.tv_sec <= 4102444800LL && t.tv_nsec >= 0 && t.tv_nsec < SECOND;
}
static int64_t ns(struct timespec t) { return (int64_t)t.tv_sec * SECOND + t.tv_nsec; }
static struct timespec stamp(int64_t n) {
 struct timespec t = {n / SECOND, n % SECOND}; return t;
}
static int sample(struct timespec *wall, struct timespec *mono) {
 struct timespec first;
 return !clock_gettime(CLOCK_MONOTONIC, &first) && !clock_gettime(CLOCK_REALTIME, wall) &&
     !clock_gettime(CLOCK_MONOTONIC, mono) && valid_time(first) && valid_time(*wall) &&
     valid_time(*mono) && ns(*mono) >= ns(first) && ns(*mono) - ns(first) < SECOND &&
     wall->tv_sec >= 1577836800;
}
static int absent(const char *path) {
 struct stat st; errno = 0; return lstat(path, &st) == -1 && errno == ENOENT;
}
static int read_marker(const char *path, struct marker *m) {
 struct stat st; unsigned char extra;
 int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
 if (fd < 0) return 0;
 int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_gid == 0 &&
     (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && st.st_size == (off_t)sizeof(*m) &&
     read(fd, m, sizeof(*m)) == (ssize_t)sizeof(*m) && read(fd, &extra, 1) == 0;
 if (close(fd)) ok = 0;
 return ok && m->magic == MAGIC && valid_time(m->wall) && valid_time(m->monotonic) &&
     m->wall.tv_sec >= 1577836800;
}
static int projected(struct marker *m, int64_t *target, int64_t *actual) {
 struct timespec wall, mono;
 if (!sample(&wall, &mono)) return 0;
 int64_t elapsed = ns(mono) - ns(m->monotonic);
 if (elapsed < 0 || elapsed > 1800 * SECOND) return 0;
 *target = ns(m->wall) + elapsed; *actual = ns(wall);
 return 1;
}
static int near(int64_t actual, int64_t expected) {
 return actual >= expected - 2 * SECOND && actual <= expected + 2 * SECOND;
}
static int change(void) {
 struct marker m; memset(&m, 0, sizeof(m)); m.magic = MAGIC;
 if (!absent(ACTIVE) || !absent(RESTORED) || !sample(&m.wall, &m.monotonic)) return 0;
 int fd = open(ACTIVE, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
 if (fd < 0) return 0;
 int ok = write(fd, &m, sizeof(m)) == (ssize_t)sizeof(m) && !fsync(fd);
 if (close(fd)) ok = 0;
 if (!ok) return 0;
 struct timespec shifted = stamp(ns(m.wall) - STEP);
 if (clock_settime(CLOCK_REALTIME, &shifted)) return 0;
 int64_t target, actual;
 return projected(&m, &target, &actual) && near(actual, target - STEP);
}
static int verify(void) {
 struct marker m; int64_t target, actual;
 return absent(ACTIVE) && read_marker(RESTORED, &m) && projected(&m, &target, &actual) && near(actual, target);
}
static int restore(void) {
 struct marker m; int64_t target, actual;
 if (absent(ACTIVE)) return absent(RESTORED) || verify();
 if (!absent(RESTORED) || !read_marker(ACTIVE, &m) || !projected(&m, &target, &actual) ||
     (!near(actual, target - STEP) && !near(actual, target))) return 0;
 struct timespec restored = stamp(target);
 if (clock_settime(CLOCK_REALTIME, &restored) || !projected(&m, &target, &actual) || !near(actual, target)) return 0;
 return !rename(ACTIVE, RESTORED) && verify();
}
int main(int argc, char **argv) {
 struct utsname u; int level, mib[] = {CTL_KERN, KERN_SECURELVL}; size_t length = sizeof(level);
 if (argc != 2 || getuid() || geteuid() || uname(&u) || strcmp(u.sysname, "OpenBSD") ||
     strcmp(u.release, "7.9") || strcmp(u.machine, "amd64") ||
     sysctl(mib, 2, &level, &length, NULL, 0) || length != sizeof(level) || level != 1) return 1;
 if (!strcmp(argv[1], "preflight")) {
  struct timespec wall, mono;
  return !(absent(ACTIVE) && absent(RESTORED) && sample(&wall, &mono));
 }
 if (!strcmp(argv[1], "change")) return !change();
 if (!strcmp(argv[1], "restore")) return !restore();
 if (!strcmp(argv[1], "verify")) return !verify();
 return 1;
}
