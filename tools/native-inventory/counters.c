/* SPDX-License-Identifier: BSD-3-Clause */
/* Independent disposable oracle: getifaddrs, not parsed netstat output. */
#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    struct ifaddrs *head, *item;
    int first = 1;
    if (geteuid() == 0 || getifaddrs(&head) == -1) return 1;
    printf("[");
    for (item = head; item; item = item->ifa_next) {
        if (!item->ifa_addr || item->ifa_addr->sa_family != AF_LINK || !item->ifa_data)
            continue;
        const struct if_data *data = item->ifa_data;
        const struct sockaddr_dl *link = (const struct sockaddr_dl *)item->ifa_addr;
        /* Kernel interface names cannot contain JSON quotes/control bytes. */
        for (const char *c = item->ifa_name; *c; ++c)
            if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
                  (*c >= '0' && *c <= '9') || *c == '.' || *c == '_' || *c == '-'))
                return 1;
        printf("%s{\"name\":\"%s\",\"index\":%u,\"mtu\":%u,\"in\":%" PRIu64 ",\"out\":%" PRIu64 "}",
            first ? "" : ",", item->ifa_name, link->sdl_index, data->ifi_mtu,
            (uint64_t)data->ifi_ibytes, (uint64_t)data->ifi_obytes);
        first = 0;
    }
    printf("]\n");
    freeifaddrs(head);
    return first ? 1 : 0;
}
