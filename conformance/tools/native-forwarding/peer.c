/* SPDX-License-Identifier: BSD-3-Clause */
/* Synthetic fixed TCP peers only; no product imports or native mutation. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RUN "/home/arxwall-forwarding/run/"
#define DEST4 "198.18.1.2"
#define DEST6 "fd00:6172:7800:2::2"
#define STREAM_COUNT 600
#define LONG_STREAM_COUNT 1800
#define BURST_COUNT 32
#define MAX_CLIENTS 64
static volatile sig_atomic_t stopping;
static void stop_signal(int sig) { (void)sig; stopping = 1; }
static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) exit(1);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static int endpoint(int family, int port, int listener) {
    int fd = socket(family, SOCK_STREAM, 0), one = 1, err = 0;
    socklen_t size = sizeof(err);
    struct timeval timeout = {3, 0};
    struct sockaddr_storage storage;
    socklen_t length;
    if (fd == -1) return -1;
    memset(&storage, 0, sizeof(storage));
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&storage;
        a->sin_len = sizeof(*a); a->sin_family = AF_INET; a->sin_port = htons((uint16_t)port);
        if (inet_pton(AF_INET, DEST4, &a->sin_addr) != 1) exit(1);
        length = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
        a->sin6_len = sizeof(*a); a->sin6_family = AF_INET6; a->sin6_port = htons((uint16_t)port);
        if (inet_pton(AF_INET6, DEST6, &a->sin6_addr) != 1) exit(1);
        length = sizeof(*a);
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one))) goto fail;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) goto fail;
    if (listener) {
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
            bind(fd, (struct sockaddr *)&storage, length) || listen(fd, 16) ||
            fcntl(fd, F_SETFL, O_NONBLOCK)) goto fail;
    } else {
        if (fcntl(fd, F_SETFL, O_NONBLOCK)) goto fail;
        if (connect(fd, (struct sockaddr *)&storage, length) == -1 && errno != EINPROGRESS) goto fail;
        struct pollfd wait = {fd, POLLOUT, 0};
        if (poll(&wait, 1, 3000) != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &size) ||
            err || fcntl(fd, F_SETFL, 0)) goto fail;
    }
    return fd;
fail:
    close(fd); return -1;
}
static int transfer(int fd, void *buffer, size_t size, int writing) {
    size_t offset = 0;
    while (offset < size) {
        ssize_t n = writing ? write(fd, (char *)buffer + offset, size - offset) :
                              read(fd, (char *)buffer + offset, size - offset);
        if (n <= 0) return -1;
        offset += (size_t)n;
    }
    return 0;
}
static int server(unsigned int budget) {
    struct pollfd descriptors[4 + MAX_CLIENTS];
    unsigned char pending[MAX_CLIENTS][8];
    size_t used[MAX_CLIENTS];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < 4 + MAX_CLIENTS; i++) descriptors[i] = (struct pollfd){-1, POLLIN, 0};
    for (int i = 0; i < 4; i++) {
        descriptors[i].fd = endpoint(i < 2 ? AF_INET : AF_INET6, 46464 + (i % 2), 1);
        if (descriptors[i].fd == -1) return 1;
    }
    int pidfile = open(RUN "server.pid", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (pidfile == -1 || daemon(0, 0) == -1) return 1;
    if (dprintf(pidfile, "%ld\n", (long)getpid()) < 0 || close(pidfile)) return 1;
    signal(SIGTERM, stop_signal); signal(SIGINT, stop_signal); signal(SIGALRM, stop_signal);
    alarm(budget);
    while (!stopping) {
        int ready = poll(descriptors, 4 + MAX_CLIENTS, 200);
        if (ready == -1) { if (errno == EINTR) continue; return 1; }
        for (int i = 0; i < 4; i++) if (descriptors[i].revents & POLLIN) {
            int fd = accept(descriptors[i].fd, NULL, NULL), slot;
            if (fd == -1) continue;
            for (slot = 0; slot < MAX_CLIENTS && descriptors[4 + slot].fd != -1; slot++) {}
            if (slot == MAX_CLIENTS) { close(fd); continue; }
            struct timeval timeout = {3, 0};
            if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout))) { close(fd); continue; }
            descriptors[4 + slot].fd = fd; used[slot] = 0;
        }
        for (int i = 0; i < MAX_CLIENTS; i++) {
            struct pollfd *p = &descriptors[4 + i];
            if (p->fd == -1 || !p->revents) continue;
            ssize_t n = read(p->fd, pending[i] + used[i], 8 - used[i]);
            if (n <= 0) { close(p->fd); p->fd = -1; continue; }
            used[i] += (size_t)n;
            if (used[i] == 8) {
                if (transfer(p->fd, pending[i], 8, 1)) { close(p->fd); p->fd = -1; }
                used[i] = 0;
            }
        }
    }
    for (int i = 0; i < 4 + MAX_CLIENTS; i++) if (descriptors[i].fd != -1) close(descriptors[i].fd);
    return unlink(RUN "server.pid") == 0 ? 0 : 1;
}
static int client(const char *mode, int family, int port, int count, int persistent) {
    int fd = -1, connections = 0, exchanges = 0;
    uint64_t start = now_ms(), maximum = 0;
    const char *reason = "none";
    for (int i = 0; i < count; i++) {
        if (fd == -1) {
            fd = endpoint(family, port, 0);
            if (fd == -1) { reason = "connect"; break; }
            connections++;
        }
        uint32_t sent[2] = {htonl(0x41525846), htonl((uint32_t)i)}, received[2];
        uint64_t beginning = now_ms();
        if (transfer(fd, sent, sizeof(sent), 1) || transfer(fd, received, sizeof(received), 0) ||
            memcmp(sent, received, sizeof(sent))) { reason = "echo"; break; }
        uint64_t elapsed = now_ms() - beginning;
        if (elapsed > maximum) maximum = elapsed;
        exchanges++;
        if (persistent && i == 0) {
            printf("{\"version\":1,\"family\":%d,\"ready\":true,\"connections\":1,\"exchanges\":1}\n",
                family == AF_INET ? 4 : 6);
            if (fflush(stdout)) { reason = "readiness"; break; }
        }
        if (!persistent) { close(fd); fd = -1; }
        if (count > 1) usleep(persistent ? 100000 : 50000);
    }
    if (fd != -1) close(fd);
    int passed = exchanges == count && !strcmp(reason, "none");
    printf("{\"version\":1,\"family\":%d,\"mode\":\"%s\",\"connections\":%d,\"exchanges\":%d,\"elapsed_ms\":%llu,\"max_echo_ms\":%llu,\"reason\":\"%s\",\"passed\":%s}\n",
        family == AF_INET ? 4 : 6, mode, connections, exchanges,
        (unsigned long long)(now_ms() - start), (unsigned long long)maximum, reason, passed ? "true" : "false");
    return passed ? 0 : 1;
}
int main(int argc, char **argv) {
    if (argc != 2 || getuid() != 32767 || geteuid() != 32767) { fputs("fixed unprivileged peer operation required\n", stderr); return 1; }
    signal(SIGPIPE, SIG_IGN);
    if (pledge("stdio inet rpath wpath cpath proc", NULL)) return 1;
    if (!strcmp(argv[1], "serve")) return server(180);
    if (!strcmp(argv[1], "serve-long")) return server(600);
    const char *operations[] = {"new4", "new6", "deny4", "deny6", "localdeny4", "localdeny6", "stream4", "stream6", "long4", "long6", "burst4", "burst6"};
    for (size_t i = 0; i < sizeof(operations) / sizeof(operations[0]); i++) if (!strcmp(argv[1], operations[i])) {
        int family = argv[1][strlen(argv[1]) - 1] == '4' ? AF_INET : AF_INET6;
        int extended = !strncmp(argv[1], "long", 4);
        int persistent = extended || !strncmp(argv[1], "stream", 6);
        int count = extended ? LONG_STREAM_COUNT : persistent ? STREAM_COUNT : !strncmp(argv[1], "burst", 5) ? BURST_COUNT : 1;
        return client(argv[1], family, strstr(argv[1], "deny") ? 46465 : 46464, count, persistent);
    }
    fputs("fixed unprivileged peer operation required\n", stderr); return 1;
}
