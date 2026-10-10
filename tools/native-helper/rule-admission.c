/* SPDX-License-Identifier: BSD-3-Clause */
/* Disposable admission-only fixture: deliberately has no PF/startup symbols. */
#include "../../native/pfrule/admission.h"
#include <sys/resource.h>
#include <unistd.h>
int main(void) {
 struct rlimit files = {128,128}, core = {0,0};
 int code;
 if (getuid() || geteuid()) _exit(71);
 closefrom(4);
 if (setrlimit(RLIMIT_NOFILE,&files) || setrlimit(RLIMIT_CORE,&core)) _exit(71);
 code = arx_rule_admit();
 if (code) _exit(code);
 if (write(1,"admitted\n",9) != 9) _exit(71);
 _exit(0);
}
