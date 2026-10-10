/* SPDX-License-Identifier: BSD-3-Clause */
/* One accepted connection in FD 3; no listener, socket path or caller options. */
#include "admission.h"
#include "launch.h"
#include <sys/resource.h>
#include <unistd.h>
int main(int argc, char **argv) {
 struct rlimit files = {128,128}, core = {0,0}, processes = {32,32};
 int code;
 (void)argv;
 if (argc != 1 || getuid() || geteuid()) _exit(71);
 closefrom(4);
 if (setrlimit(RLIMIT_NOFILE,&files) || setrlimit(RLIMIT_CORE,&core) || setrlimit(RLIMIT_NPROC,&processes)) _exit(71);
 code = arx_rule_admit();
 if (code) _exit(code); // Including kernel-installed rights, before PF opens.
 if (dup2(3,1) != 1 || close(3)) _exit(71);
 arx_rule_launch(); // Shared fixed preparation closes >=3; stdout is the reply.
}
