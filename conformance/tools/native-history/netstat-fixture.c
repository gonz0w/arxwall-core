/* SPDX-License-Identifier: BSD-3-Clause
 * Private-jail fault seam; never replaces the guest's real netstat.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
/* One atomic fixed-byte event per actual counter invocation. The root-owned
 * jail directory prevents path replacement; only the owned nobody file admits
 * appends. No PID, argument, timestamp, native row or credential is recorded. */
static int counter_attempt(void) {
 struct stat s;
 int fd = open("/counter-attempts", O_WRONLY|O_APPEND|O_NOFOLLOW);
 if (fd < 0) return 0;
 if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_nlink != 1 ||
     (s.st_mode & 07777) != 0600 || s.st_uid != 32767 || s.st_gid != 32767 ||
     s.st_size < 0 || s.st_size >= 4096) { close(fd); return 0; }
 ssize_t n;
 do { n = write(fd, "C", 1); } while (n < 0 && errno == EINTR);
 int closed = close(fd);
 return n == 1 && !closed;
}
int main(int argc, char **argv) {
 if (argc == 2 && !strcmp(argv[1], "prepare")) {
  struct stat s;
  if (getuid() || geteuid() || stat("/dev/null", &s)) return 70;
  return mknod("/arxwall-history-jail/dev/null", S_IFCHR|0666, s.st_rdev) || chmod("/arxwall-history-jail/dev/null", 0666);
 }
 /* The root-only preflight checks the fixed jail's real base read before
  * spending time on native Go builds. No path/argv/UID is caller-controlled. */
 if (argc == 2 && (!strcmp(argv[1], "preflight-ifconfig") || !strcmp(argv[1], "preflight-netstat"))) {
  int counters = !strcmp(argv[1], "preflight-netstat");
  if (getuid() || geteuid() || chroot("/arxwall-history-jail") || chdir("/") || setgroups(0, NULL) || setgid(32767) || setuid(32767)) return 80;
  char *const args[] = {counters ? "/usr/bin/netstat" : "/sbin/ifconfig", counters ? "-inb" : "-Aa", NULL};
  char *const env[] = {"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LANG=C", "LC_ALL=C", NULL};
  execve(args[0], args, env); return 81;
 }
 if (!((argc == 2 && !strcmp(argv[1], "-inb")) ||
       (argc == 6 && !strcmp(argv[1], "-rn") && !strcmp(argv[2], "-T") && !strcmp(argv[3], "0") && !strcmp(argv[4], "-f") && (!strcmp(argv[5], "inet") || !strcmp(argv[5], "inet6"))))) return 71;
 if (getuid() != 32767 || geteuid() != 32767) return 72;
 if (argc == 2 && !counter_attempt()) return 83;
 char mode[32] = {0};
 FILE *f = fopen("/fixture-mode", "r");
 if (!f) return 73;
 if (!fgets(mode, sizeof(mode), f)) { fclose(f); return 74; }
 fclose(f);
 char *const env[] = {"PATH=/bin:/usr/bin:/sbin:/usr/sbin", "LANG=C", "LC_ALL=C", NULL};
 argv[0] = "/usr/bin/netstat.real";
 if (argc == 6 || !strcmp(mode, "native\n")) { execve(argv[0], argv, env); return 75; }
 /* Both processes remain in the command group. The alarm only bounds a
  * broken fixture. The checker requires cleanup before that fallback. */
 if (!strcmp(mode, "timeout-tree\n")) {
  if (fork() < 0) return 84;
  alarm(30);
  for (;;) pause();
 }
 if (!strcmp(mode, "timeout\n")) { for (;;) pause(); }
 if (strcmp(mode, "partial\n") && strcmp(mode, "stdout-limit\n") &&
     strcmp(mode, "stderr-limit\n") && strcmp(mode, "nonzero\n")) return 76;
 /* Emit actual native rows and reap that child before the fixed fault.
  * Never promote a valid prefix from a failed command to new facts. */
 pid_t child = fork();
 if (child < 0) return 77;
 if (!child) { execve(argv[0], argv, env); _exit(78); }
 int status; pid_t waited;
 do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
 if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 79;
 if (!strcmp(mode, "nonzero\n")) return 42;
 if (!strcmp(mode, "stdout-limit\n") || !strcmp(mode, "stderr-limit\n")) {
  /* Fixed 8 MiB exceeds the public 4 MiB command budget in either stream.
   * No arbitrary payload/size/descriptor is accepted. The collector may kill
   * the group or close its reader before the whole bounded payload is sent. */
  unsigned char block[4096];
  memset(block, 'x', sizeof(block));
  int fd = !strcmp(mode, "stdout-limit\n") ? STDOUT_FILENO : STDERR_FILENO;
  for (unsigned int i = 0; i < 2048; i++) {
   size_t offset = 0;
   while (offset < sizeof(block)) {
    ssize_t n = write(fd, block + offset, sizeof(block) - offset);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return 82;
    offset += (size_t)n;
   }
  }
  return 0;
 }
 return puts("arxwall-invalid-partial-row") < 0 || fflush(stdout);
}
