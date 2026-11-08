/* SPDX-License-Identifier: BSD-3-Clause */
/* Original disposable OpenBSD 7.9 AMD64 fixture. Fixed lo0 MTU only.
 * No product import, arbitrary interface/value, output or persistent state. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct utsname system;
    struct ifreq request;
    int fd, target, result = 1;
    if (argc != 2 || getuid() != 0 || geteuid() != 0 ||
        uname(&system) != 0 || strcmp(system.sysname, "OpenBSD") != 0 ||
        strcmp(system.release, "7.9") != 0 || strcmp(system.machine, "amd64") != 0)
        return 1;
    if (strcmp(argv[1], "preflight") != 0 && strcmp(argv[1], "change") != 0 &&
        strcmp(argv[1], "restore") != 0)
        return 1;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, "lo0", 4);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1)
        return 2;
    if (ioctl(fd, SIOCGIFMTU, &request) == -1)
        goto done;
    if (strcmp(argv[1], "preflight") == 0) {
        result = request.ifr_mtu == 32768 ? 0 : 3;
        goto done;
    }
    target = strcmp(argv[1], "change") == 0 ? 16384 : 32768;
    if (request.ifr_mtu == 32768 && target == 32768) {
        result = 0; /* Idempotent cleanup before or after an unsuccessful change. */
        goto done;
    }
    if (request.ifr_mtu != (target == 16384 ? 32768 : 16384))
        goto done;
    request.ifr_mtu = target;
    if (ioctl(fd, SIOCSIFMTU, &request) == -1 ||
        ioctl(fd, SIOCGIFMTU, &request) == -1 || request.ifr_mtu != target)
        goto done;
    result = 0;
done:
    if (close(fd) != 0)
        result = 1;
    return result;
}
