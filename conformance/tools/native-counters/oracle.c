/* SPDX-License-Identifier: BSD-3-Clause */
/* Original disposable Conformance oracle, using OpenBSD getifaddrs(3).
 * AF_LINK ifa_data is struct if_data: https://man.openbsd.org/getifaddrs.3
 * No product source, netstat parser, selectors, writes or persistent service. */
#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_ROWS 4096
struct reading {
    char name[IFNAMSIZ];
    unsigned int index, mtu;
    uint64_t received, sent;
};

static int safe_name(const char *name) {
    size_t n;
    if (name == NULL || (n = strnlen(name, IFNAMSIZ)) == 0 || n == IFNAMSIZ)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)name[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    struct ifaddrs *head = NULL;
    struct reading *rows = NULL;
    size_t count = 0;
    int result = 1;
    (void)argv;
    if (argc != 1 || getuid() == 0 || geteuid() == 0)
        return 1;
    rows = calloc(MAX_ROWS, sizeof(*rows));
    if (rows == NULL || getifaddrs(&head) != 0) {
        result = 2;
        goto done;
    }
    for (const struct ifaddrs *item = head; item != NULL; item = item->ifa_next) {
        if (item->ifa_addr == NULL || item->ifa_addr->sa_family != AF_LINK)
            continue; /* Address aliases do not multiply interface totals. */
        if (item->ifa_addr->sa_len < offsetof(struct sockaddr_dl, sdl_data)) {
            result = 3;
            goto done;
        }
        if (item->ifa_data == NULL) { result = 4; goto done; }
        if (!safe_name(item->ifa_name)) { result = 5; goto done; }
        if (count == MAX_ROWS) { result = 6; goto done; }
        const struct sockaddr_dl *link = (const struct sockaddr_dl *)item->ifa_addr;
        const struct if_data *data = item->ifa_data;
        if (item->ifa_addr->sa_len < offsetof(struct sockaddr_dl, sdl_data) +
            (size_t)link->sdl_nlen + link->sdl_alen + link->sdl_slen) {
            result = 7;
            goto done;
        }
        if (link->sdl_index == 0) { result = 8; goto done; }
        for (size_t i = 0; i < count; i++)
            if (rows[i].index == link->sdl_index || strcmp(rows[i].name, item->ifa_name) == 0) {
                result = 10;
                goto done;
            }
        struct reading *row = &rows[count++];
        memcpy(row->name, item->ifa_name, strlen(item->ifa_name) + 1);
        row->index = link->sdl_index;
        row->mtu = data->ifi_mtu;
        row->received = (uint64_t)data->ifi_ibytes;
        row->sent = (uint64_t)data->ifi_obytes;
    }
    if (count == 0) { result = 11; goto done; }
    result = 12;
    /* Nothing is emitted until the entire kernel read has been validated. */
    if (printf("ARXWALL-COUNTERS-1\n") < 0)
        goto done;
    for (size_t i = 0; i < count; i++) {
        const struct reading *r = &rows[i];
        if (printf("%s\t%u\t%u\t%" PRIu64 "\t%" PRIu64 "\n",
                   r->name, r->index, r->mtu, r->received, r->sent) < 0)
            goto done;
    }
    if (printf("END\t%zu\n", count) >= 0 && fflush(stdout) == 0)
        result = 0;
done:
    if (head != NULL)
        freeifaddrs(head);
    free(rows);
    return result;
}
