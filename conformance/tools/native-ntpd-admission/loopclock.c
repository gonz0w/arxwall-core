/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable guest-only NTP fixture. The guest clock is its own reference. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct sockaddr_in local = { .sin_len = sizeof(local),
	    .sin_family = AF_INET, .sin_port = htons(123),
	    .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr_in peer;
	struct timeval tv;
	uint8_t query[49], reply[48] = { 0x24, 1, 6, 0xec };
	uint32_t stamp[2];
	int fd;

	if (argc != 2 || strcmp(argv[1], "--disposable-loopback") != 0)
		return 1;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd == -1 || bind(fd, (struct sockaddr *)&local, sizeof(local)) ||
	    setgroups(0, NULL) || setresgid(32763, 32763, 32763) ||
	    setresuid(32763, 32763, 32763) || daemon(0, 0) ||
	    pledge("stdio inet", NULL))
		return 2;
	alarm(2400);
	memcpy(reply + 12, "LAB0", 4);
	for (int i = 0; i < 256; i++) {
		socklen_t len = sizeof(peer);
		ssize_t n = recvfrom(fd, query, sizeof(query), 0,
		    (struct sockaddr *)&peer, &len);
		if (n != 48 || query[0] != 0x23 || len != sizeof(peer) ||
		    peer.sin_addr.s_addr != local.sin_addr.s_addr ||
		    gettimeofday(&tv, NULL))
			return 3;
		stamp[0] = htonl((uint32_t)tv.tv_sec + 2208988800U);
		stamp[1] = htonl(((uint64_t)tv.tv_usec << 32) / 1000000);
		memcpy(reply + 16, stamp, 8);
		memcpy(reply + 24, query + 40, 8);
		memcpy(reply + 32, stamp, 8);
		memcpy(reply + 40, stamp, 8);
		if (sendto(fd, reply, sizeof(reply), 0,
		    (struct sockaddr *)&peer, len) != 48)
			return 4;
	}
	return 0;
}
