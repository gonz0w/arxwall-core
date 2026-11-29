/* SPDX-License-Identifier: BSD-3-Clause */
#include "boot-owner.h"

#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <netinet/in.h>
#include <netinet/ip_var.h>
#include <netinet6/ip6_var.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define OWNER_DIR "/etc/arxwall"
#define OWNER_LEAF "guardian.lock"

static int lock_fd = -1;
static pid_t claimant;
static struct stat directory_identity;

static int root_directory(const struct stat *info)
{
    return S_ISDIR(info->st_mode) && !info->st_uid && !info->st_gid &&
        (info->st_mode & 07777) == 0755;
}

static int lock_file(const struct stat *info)
{
    return S_ISREG(info->st_mode) && !info->st_uid && !info->st_gid &&
        (info->st_mode & 07777) == 0600 && info->st_nlink == 1 &&
        info->st_size == 0;
}

static int same_inode(const struct stat *first, const struct stat *second)
{
    return first->st_dev == second->st_dev && first->st_ino == second->st_ino;
}

static int forwarding_off(int family, int protocol, int leaf)
{
    int mib[] = {CTL_NET, family, protocol, leaf};
    int value;
    size_t size = sizeof(value);
    return !sysctl(mib, 4, &value, &size, NULL, 0) &&
        size == sizeof(value) && value == 0;
}

int arx_guardian_boot_owner_current(void)
{
    struct stat directory, named, held;
    if (lock_fd < 3 || claimant != getpid() ||
        lstat(OWNER_DIR, &directory) || !root_directory(&directory) ||
        !same_inode(&directory_identity, &directory) ||
        lstat(OWNER_DIR "/" OWNER_LEAF, &named) || !lock_file(&named) ||
        fstat(lock_fd, &held) || !lock_file(&held) || !same_inode(&named, &held))
        return -1;
    return forwarding_off(PF_INET, IPPROTO_IP, IPCTL_FORWARDING) &&
        forwarding_off(PF_INET6, IPPROTO_IPV6, IPV6CTL_FORWARDING) ? 0 : -1;
}

int arx_guardian_boot_owner_acquire(void)
{
    struct utsname host;
    struct stat root, etc, before, opened, named, file;
    if (claimant || getuid() || geteuid() || getgid() || getegid() ||
        uname(&host) || strcmp(host.sysname, "OpenBSD") ||
        strcmp(host.release, "8.0") || strcmp(host.machine, "amd64"))
        return -1;
    claimant = getpid();
    if (lstat("/", &root) || !root_directory(&root) ||
        lstat("/etc", &etc) || !root_directory(&etc) ||
        lstat(OWNER_DIR, &before) || !root_directory(&before))
        return -1;
    int directory = open(OWNER_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) return -1;
    int result = -1;
    if (directory >= 3 && !fstat(directory, &opened) && root_directory(&opened) &&
        same_inode(&before, &opened) &&
        !fstatat(directory, OWNER_LEAF, &named, AT_SYMLINK_NOFOLLOW) &&
        lock_file(&named)) {
        int fd = openat(directory, OWNER_LEAF, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 3 && !fstat(fd, &file) && lock_file(&file) &&
            same_inode(&named, &file) && !flock(fd, LOCK_EX | LOCK_NB)) {
            lock_fd = fd;
            directory_identity = opened;
            result = arx_guardian_boot_owner_current();
        } else if (fd >= 0) {
            (void)close(fd);
        }
    }
    if (close(directory)) return -1;
    return result;
}

#else
int arx_guardian_boot_owner_acquire(void) { return -1; }
int arx_guardian_boot_owner_current(void) { return -1; }
#endif
