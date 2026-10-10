/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_RULE_ADMISSION_H
#define ARX_RULE_ADMISSION_H
/* Authenticate connected Unix stream FD 3 and exact request + write EOF.
 * Any error mandates immediate process exit, including installed SCM_RIGHTS.
 * No PF/startup/exec operation may precede success. */
int arx_rule_admit(void);
#endif
