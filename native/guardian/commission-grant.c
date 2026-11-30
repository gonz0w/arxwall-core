/* SPDX-License-Identifier: BSD-3-Clause */
#include "commission-grant.h"

#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <poll.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

#define INSTALLER_CHANNEL 7
#define INSTALLER_REPLY_TIMEOUT_MS 30000

static int acquired_root = -1;
static int attempted, close_attempted;
static pid_t acquiring_process, original_supervisor;

static int
installer_kernel(void)
{
    struct utsname host;
    int mib[] = {CTL_KERN, KERN_VERSION};
    char version[1024];
    size_t n = sizeof(version);

    return !getuid() && !geteuid() && !getgid() && !getegid() &&
        !uname(&host) && !strcmp(host.sysname, "OpenBSD") &&
        !strcmp(host.release, "8.0") && !strcmp(host.machine, "amd64") &&
        !sysctl(mib, 2, version, &n, NULL, 0) && n <= sizeof(version) &&
        memchr(version, '\0', n) && strstr(version, "(RAMDISK_CD)");
}

static int
installer_peer(pid_t *supervisor)
{
    struct sockpeercred peer;
    socklen_t n = sizeof(peer);
    int domain, type;
    socklen_t width = sizeof(int);

    if (getsockopt(INSTALLER_CHANNEL, SOL_SOCKET, SO_DOMAIN, &domain, &width) ||
        width != sizeof(domain) || domain != AF_UNIX ||
        getsockopt(INSTALLER_CHANNEL, SOL_SOCKET, SO_TYPE, &type, &width) ||
        width != sizeof(type) || type != SOCK_STREAM ||
        getsockopt(INSTALLER_CHANNEL, SOL_SOCKET, SO_PEERCRED, &peer, &n) ||
        n != sizeof(peer) || peer.uid || peer.gid || peer.pid <= 1 ||
        peer.pid == getpid() || kill(peer.pid, 0) ||
        (*supervisor && *supervisor != peer.pid))
        return -1;
    /* RAMDISK_CD omits KERN_PROC. An unchanged live socket peer and a matching
     * root are observations. Issuer identity still depends on authenticated
     * launch custody and is not inferred from the peer's root credentials. */
    *supervisor = peer.pid;
    return 0;
}

static int
current_root(int fd)
{
    struct stat supplied, named;
    struct statfs mount;

    return !fstat(fd, &supplied) && !lstat("/", &named) &&
        S_ISDIR(supplied.st_mode) && !supplied.st_uid && !supplied.st_gid &&
        (supplied.st_mode & 07777) == 0755 &&
        supplied.st_dev == named.st_dev && supplied.st_ino == named.st_ino &&
        !fstatfs(fd, &mount) && !mount.f_owner && (mount.f_flags & MNT_LOCAL) &&
        !(mount.f_flags & (MNT_RDONLY | MNT_ASYNC)) &&
        !strcmp(mount.f_fstypename, "ffs");
}

int
arx_guardian_installer_grant_current(void)
{
    struct pollfd channel = {.fd = INSTALLER_CHANNEL, .events = POLLIN};
    return acquired_root >= 3 && !close_attempted &&
        acquiring_process == getpid() && current_root(acquired_root) &&
        !installer_peer(&original_supervisor) && poll(&channel, 1, 0) == 0 ? 0 : -1;
}

int
arx_guardian_installer_grant_release(void)
{
    if (acquired_root < 0 || close_attempted || acquiring_process != getpid())
        return -1;
    close_attempted = 1;
    if (close(acquired_root))
        return -1;
    acquired_root = -1;
    return 0;
}

int
arx_guardian_installer_grant_complete(void)
{
    struct pollfd ready = {.fd = INSTALLER_CHANNEL, .events = POLLIN};
    char reply[2];
    struct iovec bytes = {.iov_base = reply, .iov_len = sizeof(reply)};
    struct msghdr message = {.msg_iov = &bytes, .msg_iovlen = 1};

    if (arx_guardian_installer_grant_current() || arx_guardian_installer_grant_release())
        return -1;
    /* The supervisor can close after replying. Read a queued reply even when
     * poll also reports a hangup, and accept only the single completion byte. */
    int confirmed = send(INSTALLER_CHANNEL, "C", 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1 &&
        poll(&ready, 1, INSTALLER_REPLY_TIMEOUT_MS) == 1 &&
        (ready.revents & POLLIN) && !(ready.revents & (POLLERR | POLLNVAL)) &&
        recvmsg(INSTALLER_CHANNEL, &message, MSG_DONTWAIT) == 1 &&
        !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && reply[0] == 'C';
    return !close(INSTALLER_CHANNEL) && confirmed ? 0 : -1;
}

int
arx_guardian_installer_grant_acquire(void)
{
    struct pollfd ready = {.fd = INSTALLER_CHANNEL, .events = POLLIN};
    char kind;
    struct iovec byte = {.iov_base = &kind, .iov_len = sizeof(kind)};
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } control = {0};
    struct msghdr message = {
        .msg_iov = &byte, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)
    };
    int descriptor = -1, received = 0;

    if (attempted || !installer_kernel() || installer_peer(&original_supervisor))
        return -1;
    attempted = 1;
    if (send(INSTALLER_CHANNEL, "G", 1, MSG_NOSIGNAL) != 1 ||
        poll(&ready, 1, INSTALLER_REPLY_TIMEOUT_MS) != 1 || !(ready.revents & POLLIN) ||
        recvmsg(INSTALLER_CHANNEL, &message, MSG_CMSG_CLOEXEC) != 1)
        return -1;
    for (struct cmsghdr *item = CMSG_FIRSTHDR(&message); item;
        item = CMSG_NXTHDR(&message, item)) {
        if (item->cmsg_level != SOL_SOCKET || item->cmsg_type != SCM_RIGHTS ||
            item->cmsg_len < CMSG_LEN(0))
            continue;
        size_t bytes = item->cmsg_len - CMSG_LEN(0);
        for (size_t at = 0; at + sizeof(int) <= bytes; at += sizeof(int)) {
            int fd;
            memcpy(&fd, CMSG_DATA(item) + at, sizeof(fd));
            if (received++)
                (void)close(fd);
            else
                descriptor = fd;
        }
    }
    if (descriptor < 0)
        return -1;
    acquiring_process = getpid();
    acquired_root = descriptor;
    if (received == 1 && kind == 'T' &&
        !(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) &&
        !arx_guardian_installer_grant_current())
        return 0;
    (void)arx_guardian_installer_grant_release();
    return -1;
}
#else
int arx_guardian_installer_grant_acquire(void) { return -1; }
int arx_guardian_installer_grant_current(void) { return -1; }
int arx_guardian_installer_grant_release(void) { return -1; }
int arx_guardian_installer_grant_complete(void) { return -1; }
#endif

int
arx_guardian_observe_installer_grant(void)
{
    return !arx_guardian_installer_grant_acquire() &&
        !arx_guardian_installer_grant_release() ? 0 : -1;
}
