/* SPDX-License-Identifier: BSD-3-Clause */
#include "runtime-seal.h"
#include "admission.h"
#include "compiler.h"
#include "lan-platform.h"
#include "platform.h"

#if !defined(ARX_RUNTIME_SEALED) || !defined(ARX_RECOVERY_SEALED) || !defined(__OpenBSD__) || !defined(__amd64__)
#error The sealed runtime profile requires the native sealed boot.
#endif
#include <sys/stat.h>
#include <fcntl.h>
#include <sha2.h>
#include <string.h>
#include <unistd.h>

static pid_t owner;
static int attempted;

static const struct material {
    const char *path, *digest;
    mode_t mode;
    off_t cap;
} materials[] = {
    [ARX_SEAL_COMPILER] = {"/usr/local/libexec/arxwall-policy-compiler", ARX_RUNTIME_COMPILER_SHA256, 0555, 64*1024*1024},
    [ARX_SEAL_VERIFIER] = {"/usr/local/libexec/arxwall-lan-verifier", ARX_RUNTIME_VERIFIER_SHA256, 0555, 64*1024*1024},
    [ARX_SEAL_CERT] = {"/etc/arxwall/confirmation/confirmation.crt", ARX_RUNTIME_CERT_SHA256, 0444, 65536},
    [ARX_SEAL_KEY] = {"/etc/arxwall/confirmation/confirmation.key", ARX_RUNTIME_KEY_SHA256, 0400, 16384},
};

int arx_guardian_runtime_material(enum arx_guardian_runtime_material kind, int fd)
{
    if ((unsigned)kind >= sizeof(materials)/sizeof(materials[0]))
        return -1;
    const struct material *m = &materials[kind];
    struct stat held, named;
    if (fstat(fd, &held) || lstat(m->path, &named) ||
        !S_ISREG(held.st_mode) || held.st_uid || held.st_gid || held.st_nlink != 1 ||
        (held.st_mode & 07777) != m->mode || held.st_size <= 0 || held.st_size > m->cap ||
        held.st_dev != named.st_dev || held.st_ino != named.st_ino)
        return -1;
    unsigned char bytes[32768];
    char digest[SHA256_DIGEST_STRING_LENGTH];
    SHA2_CTX hash;
    SHA256Init(&hash);
    for (off_t at = 0; at < held.st_size;) {
        size_t size = (size_t)(held.st_size - at);
        if (size > sizeof(bytes))
            size = sizeof(bytes);
        ssize_t n = pread(fd, bytes, size, at);
        if (n <= 0)
            return -1;
        SHA256Update(&hash, bytes, (size_t)n);
        explicit_bzero(bytes, (size_t)n);
        at += n;
    }
    return SHA256End(&hash,digest) && !strcmp(digest,m->digest) ? 0 : -1;
}

static int watchdog_idle(void)
{
    struct stat bmc;
    int period, automatic;
    return lstat("/dev/ipmi0",&bmc) || !S_ISCHR(bmc.st_mode) ||
        arx_guardian_period_read(&period) || period ||
        arx_guardian_auto_read(&automatic) || automatic ? -1 : 0;
}

int arx_guardian_runtime_seal_acquire(void)
{
    if (attempted || arx_guardian_boot_admission())
        return -1;
    attempted = 1;
    struct stat credentials;
    if (lstat("/etc/arxwall/confirmation",&credentials) || !S_ISDIR(credentials.st_mode) ||
        credentials.st_uid || credentials.st_gid || (credentials.st_mode & 07777) != 0700)
        return -1;
    for (unsigned i = 0; i < sizeof(materials)/sizeof(materials[0]); ++i) {
        int fd = open(materials[i].path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if (fd < 0)
            return -1;
        int invalid = arx_guardian_runtime_material(i,fd);
        if (close(fd) || invalid)
            return -1;
    }
    if (watchdog_idle() || arx_guardian_boot_admission())
        return -1;
    owner = getpid();
    return 0;
}

int arx_guardian_lan_platform_admission(void)
{
    return owner == getpid() ? arx_guardian_boot_admission() : -1;
}

int arx_guardian_compiler_admission(void)
{
    return owner == getpid() ? arx_guardian_boot_admission() : -1;
}

int arx_guardian_watchdog_profile(int *period, int *maximum)
{
    if (!period || !maximum)
        return -1;
    *period = *maximum = 0;
    if (owner != getpid() || arx_guardian_boot_admission() || watchdog_idle())
        return -1;
    *period = *maximum = 10;
    return 0;
}
