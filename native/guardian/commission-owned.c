/* SPDX-License-Identifier: BSD-3-Clause */
#include "commission-owned.h"
#include "admission.h"
#include "commission-grant.h"
#include "compiler.h"
#include "store-platform.h"

#if !defined(__OpenBSD__) || !defined(__amd64__) || !defined(ARX_COMMISSION_SEALED)
#error The sealed commissioning executable requires native OpenBSD amd64 and a signed installation build.
#endif
#include <sys/stat.h>
#include <fcntl.h>
#include <poll.h>
#include <sha2.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define PREFIX_BYTES 200
#define INSTALL_INPUTS "/var/db/bootweave-probe"
_Static_assert(sizeof(ARX_COMMISSION_REQUEST_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed request");
_Static_assert(sizeof(ARX_COMMISSION_FRAME_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed frame");
_Static_assert(sizeof(ARX_COMMISSION_COMPILER_SHA256) == SHA256_DIGEST_STRING_LENGTH, "sealed compiler");

enum phase { NEW, AUTHENTICATED, MATCHED, RETIRED };
static enum phase phase;
static pid_t owner;
static size_t input_size, position;
static unsigned char request[ARX_GUARDIAN_COMPILER_DECLARED_REQUEST_MAX];
static unsigned char input[PREFIX_BYTES + ARX_GUARDIAN_BASELINE_MAX];

static int sealed_bytes(const unsigned char *bytes, size_t size, const char *expected)
{
    char digest[SHA256_DIGEST_STRING_LENGTH];
    return SHA256Data(bytes, size, digest) != NULL && !strcmp(digest, expected);
}

static ssize_t read_owned_file(int directory, const char *name, unsigned char *bytes, size_t maximum)
{
    struct stat stat;
    int fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    ssize_t result = -1;
    if (!fstat(fd, &stat) && S_ISREG(stat.st_mode) && !stat.st_uid && !stat.st_gid &&
        !(stat.st_mode & 0022) && stat.st_nlink == 1 && stat.st_size > 0 &&
        (uintmax_t)stat.st_size <= maximum) {
        size_t size = (size_t)stat.st_size;
        size_t read_size = 0;
        while (read_size < size) {
            ssize_t n = read(fd, bytes + read_size, size - read_size);
            if (n <= 0)
                break;
            read_size += (size_t)n;
        }
        unsigned char extra;
        if (read_size == size && read(fd, &extra, 1) == 0)
            result = (ssize_t)size;
    }
    return close(fd) ? -1 : result;
}

int arx_guardian_compiler_admission(void)
{
    return phase == AUTHENTICATED && owner == getpid() ?
        arx_guardian_installer_grant_current() : -1;
}

int arx_guardian_commission_admission(void)
{
    return phase == MATCHED && owner == getpid() ?
        arx_guardian_installer_grant_current() : -1;
}

int arx_guardian_commission_compiler_image(int fd)
{
    unsigned char bytes[65536];
    char digest[SHA256_DIGEST_STRING_LENGTH];
    SHA2_CTX hash;
    off_t offset = 0;
    SHA256Init(&hash);
    while (offset <= 64 * 1024 * 1024) {
        ssize_t n = pread(fd, bytes, sizeof(bytes), offset);
        if (n < 0)
            return -1;
        if (n == 0)
            return SHA256End(&hash, digest) && !strcmp(digest, ARX_COMMISSION_COMPILER_SHA256) ? 0 : -1;
        SHA256Update(&hash, bytes, (size_t)n);
        offset += n;
    }
    return -1;
}

int arx_guardian_commission_owned_prepare(void)
{
    struct stat stat;
    if (phase != NEW || owner || arx_guardian_installer_grant_current())
        return -1;
    owner = getpid();
    int directory = open(INSTALL_INPUTS, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0)
        return -1;
    ssize_t request_size = -1, frame_size = -1;
    if (!fstat(directory, &stat) && !stat.st_uid && !stat.st_gid &&
        (stat.st_mode & 07777) == 0700) {
        request_size = read_owned_file(directory, "request.bin", request, sizeof(request));
        frame_size = read_owned_file(directory, "prepared-input", input, sizeof(input));
    }
    if (close(directory) || request_size < 16 || frame_size <= PREFIX_BYTES ||
        memcmp(request, "ARXCQ01\n", 8) || memcmp(input, "ARXCI03\n", 8) ||
        !sealed_bytes(request, (size_t)request_size, ARX_COMMISSION_REQUEST_SHA256) ||
        !sealed_bytes(input, (size_t)frame_size, ARX_COMMISSION_FRAME_SHA256) ||
        arx_guardian_installer_grant_current())
        return -1;

    phase = AUTHENTICATED;
    const struct arx_guardian_compiler_attempt *compiler = NULL;
    int status = arx_guardian_compiler_attempt_begin(request, (size_t)request_size, &compiler);
    if (!status) {
        do {
            status = arx_guardian_compiler_attempt_step(compiler);
            if (!status)
                (void)poll(NULL, 0, 10);
        } while (!status);
    }
    size_t size = 0;
    const unsigned char *baseline = arx_guardian_compiler_attempt_output(compiler, &size);
    int matched = status == 1 && baseline && size == (size_t)frame_size - PREFIX_BYTES &&
        !memcmp(baseline, input + PREFIX_BYTES, size) &&
        !arx_guardian_compiler_attempt_current(compiler) && !arx_guardian_installer_grant_current();
    if (matched)
        memcpy(input + PREFIX_BYTES, baseline, size);
    phase = RETIRED;
    if (compiler && arx_guardian_compiler_attempt_release(compiler))
        for (;;) (void)pause();
    if (!matched || arx_guardian_installer_grant_current())
        return -1;
    input_size = (size_t)frame_size;
    phase = MATCHED;
    return 0;
}

ssize_t arx_guardian_commission_owned_read(void *context, unsigned char *bytes, size_t size)
{
    (void)context;
    if (arx_guardian_commission_admission())
        return -1;
    if (size > input_size - position)
        size = input_size - position;
    memcpy(bytes, input + position, size);
    position += size;
    return (ssize_t)size;
}
