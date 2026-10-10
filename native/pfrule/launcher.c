/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed foreground entry; no caller options or service installation. */
#include "launch.h"
#include <unistd.h>
int main(int argc, char **argv) {
 (void)argv;
 if (argc != 1 || getuid() || geteuid()) _exit(71);
 arx_rule_launch();
}
