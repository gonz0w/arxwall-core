/* SPDX-License-Identifier: BSD-3-Clause
 * Separately built disposable image; fixed synthetic daemon, same product
 * startup/drop/listener/decoder. No production runtime test switch exists.
 */
#define main product_main
#include "../../native/ntpd-status/reader.c"
#undef main
int main(int argc, char **argv) {
 (void)argv;
 if (argc != 1 || getuid() || geteuid() || getgid() || getegid() || issetugid() || !profile()) return 1;
 return run_reader("/var/run/arxwall-ntpd-synthetic.sock","/var/run/arxwall-ntpd-status");
}
