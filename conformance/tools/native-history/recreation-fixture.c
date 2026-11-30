/* SPDX-License-Identifier: BSD-3-Clause */
/* Original test-only OpenBSD 7.9 AMD64 controller: fixed owned lo1 only. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define MARKER "/home/arxwall-conformance/recreation-owned"

static int ownership(uint32_t *index) {
    struct stat st;
    int fd = open(MARKER, O_RDONLY | O_NOFOLLOW);
    int ok;
    if (fd == -1)
        return -1;
    ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1 &&
        st.st_size == (off_t)sizeof(*index) && read(fd, index, sizeof(*index)) == (ssize_t)sizeof(*index) && *index != 0;
    if (close(fd) != 0)
        ok = 0;
    return ok ? 0 : -1;
}
int main(int argc, char **argv) {
    struct utsname system;
    struct ifreq request;
    struct stat st;
    uint32_t index, owned;
    int fd, marker, result = 1, absent;
    if (argc != 2 || getuid() != 0 || geteuid() != 0 ||
        uname(&system) != 0 || strcmp(system.sysname, "OpenBSD") != 0 ||
        strcmp(system.release, "7.9") != 0 || strcmp(system.machine, "amd64") != 0)
        return 1;
    if (strcmp(argv[1], "preflight") != 0 && strcmp(argv[1], "create") != 0 &&
        strcmp(argv[1], "destroy") != 0 && strcmp(argv[1], "cleanup") != 0)
        return 1;
    index = if_nametoindex("lo1");
    absent = lstat(MARKER, &st) == -1 && errno == ENOENT;
    if (strcmp(argv[1], "preflight") == 0)
        return index == 0 && absent ? 0 : 1;
    if (strcmp(argv[1], "cleanup") == 0 && index == 0 && absent)
        return 0;
    memset(&request, 0, sizeof(request));
    memcpy(request.ifr_name, "lo1", 4);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1)
        return 1;
    if (strcmp(argv[1], "create") == 0) {
        if (index != 0 || !absent)
            goto done;
        marker = open(MARKER, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (marker == -1)
            goto done;
        if (ioctl(fd, SIOCIFCREATE, &request) == -1) {
            close(marker);
            unlink(MARKER);
            goto done;
        }
        index = if_nametoindex("lo1");
        result = index != 0 && write(marker, &index, sizeof(index)) == (ssize_t)sizeof(index) ? 0 : 1;
        if (close(marker) != 0)
            result = 1;
        if (result != 0) {
            /* Only an interface created by this call is admitted for rollback. */
            if (ioctl(fd, SIOCIFDESTROY, &request) == 0 && if_nametoindex("lo1") == 0)
                unlink(MARKER);
        }
    } else {
        if (ownership(&owned) != 0 || (index != 0 && index != owned))
            goto done;
        if (index == 0 && strcmp(argv[1], "destroy") == 0)
            goto done;
        if (index != 0 && ioctl(fd, SIOCIFDESTROY, &request) == -1)
            goto done;
        if (if_nametoindex("lo1") != 0 || unlink(MARKER) != 0)
            goto done;
        result = 0;
    }
done:
    if (close(fd) != 0)
        result = 1;
    return result;
}
