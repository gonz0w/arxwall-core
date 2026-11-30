/* SPDX-License-Identifier: BSD-3-Clause */
/* Original fixed unprivileged lo0 common-flags oracle, no product imports. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct utsname system;
    struct ifreq request;
    unsigned int flags, extended;
    int fd;
    (void)argv;
    if (argc != 1 || getuid() != 32767 || geteuid() != 32767 ||
        getgid() != 32767 || getegid() != 32767 ||
        uname(&system) != 0 || strcmp(system.sysname, "OpenBSD") != 0 ||
        strcmp(system.release, "7.9") != 0 || strcmp(system.machine, "amd64") != 0)
        return 1;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, "lo0", 4);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1)
        return 1;
    if (ioctl(fd, SIOCGIFFLAGS, &request) == -1) {
        close(fd);
        return 1;
    }
    flags = (unsigned short)request.ifr_flags;
    if (ioctl(fd, SIOCGIFXFLAGS, &request) == -1) {
        close(fd);
        return 1;
    }
    extended = (unsigned short)request.ifr_flags;
    if (close(fd) != 0)
        return 1;
    return printf("ARXWALL-FLAGS-2\n%u\n%u\n", flags, extended) >= 0 && fflush(stdout) == 0 ? 0 : 1;
}
