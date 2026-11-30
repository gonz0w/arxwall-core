/* SPDX-License-Identifier: BSD-3-Clause */
#include "boot-seal.h"
#include "admission.h"
#include "boot-owner.h"
#include "install-platform.h"
#include "platform.h"

#if !defined(ARX_RECOVERY_SEALED) || !defined(__OpenBSD__) || !defined(__amd64__)
#error The sealed recovery profile requires a native OpenBSD amd64 build.
#endif

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <fcntl.h>
#include <sha2.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(ARX_RECOVERY_RC_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed rc");
_Static_assert(sizeof(ARX_RECOVERY_ENROLLMENT_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed enrollment");
_Static_assert(sizeof(ARX_RECOVERY_SELECTOR_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed selector");

static pid_t owner;
static int attempted;

static int sealed_file(int dir, const char *name, mode_t mode, size_t expected_size,
    const char *expected_digest)
{
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    unsigned char bytes[65536];
    char digest[SHA256_DIGEST_STRING_LENGTH];
    int matched = 0;
    if (expected_size <= sizeof(bytes) && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
        !st.st_uid && !st.st_gid && (st.st_mode & 07777) == mode && st.st_nlink == 1 &&
        st.st_size == (off_t)expected_size) {
        size_t offset = 0;
        while (offset < expected_size) {
            ssize_t n = read(fd, bytes + offset, expected_size - offset);
            if (n <= 0)
                break;
            offset += (size_t)n;
        }
        unsigned char extra;
        matched = offset == expected_size && read(fd, &extra, 1) == 0 &&
            SHA256Data(bytes, offset, digest) && !strcmp(digest, expected_digest);
    }
    return close(fd) || !matched ? -1 : 0;
}

static int directory(int parent, const char *name, mode_t mode)
{
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (!fstat(fd, &st) && S_ISDIR(st.st_mode) && !st.st_uid && !st.st_gid &&
        (st.st_mode & 07777) == mode)
        return fd;
    (void)close(fd);
    return -1;
}

static int sealed_state(void)
{
    int etc = directory(AT_FDCWD, "/etc", 0755);
    if (etc < 0)
        return -1;
    int app = directory(etc, "arxwall", 0755);
    int store = app < 0 ? -1 : directory(app, "policy-state", 0700);
    int failed = store < 0 || sealed_file(etc, "rc", 0555, ARX_RECOVERY_RC_SIZE,
        ARX_RECOVERY_RC_SHA256) ||
        sealed_file(store, "enrollment.record", 0600, 512, ARX_RECOVERY_ENROLLMENT_SHA256);
#ifndef ARX_COMMISSIONED_BOOT
    if (!failed)
        failed = sealed_file(store, "current.record", 0600, 160, ARX_RECOVERY_SELECTOR_SHA256);
#endif
    if (store >= 0 && close(store)) failed = 1;
    if (app >= 0 && close(app)) failed = 1;
    if (close(etc)) failed = 1;
    return failed ? -1 : 0;
}

static int startup_block(void)
{
    int fd = arx_guardian_install_pf();
    if (fd < 0)
        return -1;
    struct pfioc_rule rule = {0};
    struct pf_status state = {0};
    const struct pf_addr zero = {0};
    uint32_t count, ticket;
    int failed = arx_guardian_install_running(fd) || arx_guardian_install_noanchors(fd) ||
        ioctl(fd, DIOCGETSTATUS, &state) || state.states ||
        arx_guardian_install_rules(fd, &ticket, &count);
    if (!failed) {
        rule.ticket = ticket;
        failed = count != 1 || ioctl(fd, DIOCGETRULE, &rule) || rule.nr ||
            rule.anchor[0] || rule.anchor_call[0] || rule.rule.action != PF_DROP ||
            rule.rule.direction || rule.rule.af || rule.rule.proto || rule.rule.ifname[0] ||
            rule.rule.src.neg || rule.rule.dst.neg ||
            rule.rule.src.addr.type != PF_ADDR_ADDRMASK || rule.rule.dst.addr.type != PF_ADDR_ADDRMASK ||
            memcmp(&rule.rule.src.addr.v.a.mask, &zero, sizeof(zero)) ||
            memcmp(&rule.rule.dst.addr.v.a.mask, &zero, sizeof(zero)) ||
            rule.rule.src.port_op || rule.rule.dst.port_op;
        if (arx_guardian_install_end(fd, ticket)) failed = 1;
    }
    return close(fd) || failed ? -1 : 0;
}

int arx_guardian_boot_seal_acquire(void)
{
    struct stat output;
    int period, automatic;
    if (attempted)
        return -1;
    attempted = 1;
    if (arx_guardian_boot_owner_current() || fstat(STDOUT_FILENO, &output) ||
        !(S_ISFIFO(output.st_mode) || S_ISSOCK(output.st_mode)) ||
        arx_guardian_period_read(&period) || period ||
        arx_guardian_auto_read(&automatic) || automatic ||
        sealed_state() || startup_block() || arx_guardian_boot_owner_current())
        return -1;
    owner = getpid();
    return 0;
}

int arx_guardian_boot_admission(void)
{
    return owner == getpid() ? arx_guardian_boot_owner_current() : -1;
}

int arx_guardian_installed_admission(void)
{
    /* The sealed executable uses this common store gate for recovery only. */
    return arx_guardian_boot_admission();
}
