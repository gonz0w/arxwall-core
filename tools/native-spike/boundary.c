/* SPDX-License-Identifier: BSD-3-Clause
 * Research-only OpenBSD libc probes. Never installed as a production helper.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define GO_PROBE "/home/arxwall-native/go-probe"

static int peer(int other)
{
    char dir[] = "/tmp/arxwall-peer.XXXXXXXX";
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    uid_t uid;
    gid_t gid;
    pid_t child;
    int listener, fd, status;
    if (mkdtemp(dir) == NULL || chmod(dir, 0711) == -1) return 1;
    if (snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/socket", dir) >= (int)sizeof(addr.sun_path)) return 1;
    listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener == -1 || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == -1 ||
        chmod(addr.sun_path, 0666) == -1 || listen(listener, 1) == -1) return 1;
    child = fork();
    if (child == -1) return 1;
    if (child == 0) {
        close(listener);
        if (other && (setgroups(0, NULL) == -1 || setgid(32767) == -1 || setuid(32767) == -1)) _exit(1);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd == -1 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == -1) _exit(1);
        close(fd);
        _exit(0);
    }
    fd = accept(listener, NULL, NULL);
    if (fd == -1 || getpeereid(fd, &uid, &gid) == -1) return 1;
    close(fd);
    close(listener);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 1;
    unlink(addr.sun_path);
    rmdir(dir);
    if (uid != (other ? 32767U : 0U) || gid != (other ? 32767U : 0U)) return 1;
    printf("{\"peer_uid\":%u,\"peer_gid\":%u,\"passed\":true}\n", uid, gid);
    return 0;
}

static int veil(void)
{
    int fd;
    if (unveil("/etc/hosts", "r") == -1 || unveil(NULL, NULL) == -1) return 1;
    fd = open("/etc/hosts", O_RDONLY);
    if (fd == -1) return 1;
    close(fd);
    fd = open("/etc/hosts", O_WRONLY);
    if (fd != -1 || errno != EACCES) return 1;
    fd = open("/etc/passwd", O_RDONLY);
    if (fd != -1 || errno != ENOENT) return 1;
    if (unveil("/etc/passwd", "r") != -1 || errno != EPERM) return 1;
    puts("{\"unveil_read\":true,\"write_denied\":true,\"hidden_denied\":true,\"locked\":true}");
    return 0;
}

int main(int argc, char **argv)
{
    char *const runtime_args[] = {GO_PROBE, "runtime", NULL};
    char *const observe_args[] = {GO_PROBE, "observe", NULL};
    char *const clean_env[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C", "LANG=C", "PAGER=cat", NULL};
    if (argc != 2) return 2;
    if (strcmp(argv[1], "peer-root") == 0) return peer(0);
    if (strcmp(argv[1], "peer-other") == 0) return peer(1);
    if (strcmp(argv[1], "unveil") == 0) return veil();
    if (strcmp(argv[1], "go-stdio") == 0) {
        if (pledge("stdio rpath exec", "stdio") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-stdio-rpath") == 0) {
        if (pledge("stdio rpath exec", "stdio rpath") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-stdio-ps") == 0) {
        if (pledge("stdio rpath exec ps", "stdio ps") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-stdio-proc") == 0) {
        if (pledge("stdio rpath exec proc", "stdio proc") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-stdio-rpath-proc") == 0) {
        if (pledge("stdio rpath exec proc", "stdio rpath proc") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-runtime-control") == 0) {
        if (pledge("stdio rpath exec", "stdio rpath unix inet proc exec") == -1) return 1;
        execve(GO_PROBE, runtime_args, clean_env);
        return 1;
    }
    if (strcmp(argv[1], "go-observe") == 0) {
        if (pledge("stdio rpath exec", "stdio rpath unix inet proc exec") == -1) return 1;
        execve(GO_PROBE, observe_args, clean_env);
        return 1;
    }
    return 2;
}
