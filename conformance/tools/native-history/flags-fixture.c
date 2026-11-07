/* SPDX-License-Identifier: BSD-3-Clause */
/* Original test-only OpenBSD 7.9 AMD64 controller. Fixed lo0 DEBUG only. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <string.h>
#include <unistd.h>

#define ORIGINAL 0x8049U
#define CHANGED  0x804dU

int main(int argc, char **argv) {
    struct utsname system;
    struct ifreq request;
    unsigned int flags, target;
    int fd, result = 1;
    if (argc != 2 || getuid() != 0 || geteuid() != 0 ||
        uname(&system) != 0 || strcmp(system.sysname, "OpenBSD") != 0 ||
        strcmp(system.release, "7.9") != 0 || strcmp(system.machine, "amd64") != 0 ||
        IFF_DEBUG != 0x4 || (ORIGINAL ^ CHANGED) != IFF_DEBUG)
        return 1;
    if (strcmp(argv[1], "preflight") != 0 && strcmp(argv[1], "change") != 0 &&
        strcmp(argv[1], "restore") != 0)
        return 1;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, "lo0", 4);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1)
        return 1;
    if (ioctl(fd, SIOCGIFMTU, &request) == -1 || request.ifr_mtu != 32768 ||
        ioctl(fd, SIOCGIFFLAGS, &request) == -1)
        goto done;
    flags = (unsigned short)request.ifr_flags;
    if (strcmp(argv[1], "preflight") == 0) {
        result = flags == ORIGINAL ? 0 : 1;
        goto done;
    }
    target = strcmp(argv[1], "change") == 0 ? CHANGED : ORIGINAL;
    if (flags == ORIGINAL && target == ORIGINAL) {
        result = 0;
        goto done;
    }
    if (flags != (target == CHANGED ? ORIGINAL : CHANGED))
        goto done;
    request.ifr_flags = (short)target;
    if (ioctl(fd, SIOCSIFFLAGS, &request) == -1 ||
        ioctl(fd, SIOCGIFFLAGS, &request) == -1 || (unsigned short)request.ifr_flags != target)
        goto done;
    result = 0;
done:
    if (close(fd) != 0)
        result = 1;
    return result;
}
