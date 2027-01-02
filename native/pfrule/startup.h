/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_RULE_STARTUP_H
#define ARX_RULE_STARTUP_H

#include <string.h>

static inline int
arx_rule_profile(const char *system, const char *release, const char *machine)
{
	return !strcmp(system, "OpenBSD") && !strcmp(machine, "amd64") &&
	    (!strcmp(release, "7.9") || !strcmp(release, "8.0"));
}

/* Fixed pre-runtime component, not a service entry or caller-controlled API.
 * Failed preparation/entry requires immediate process exit. */
struct arx_rule_startup {
	int jail;
	int owner;
};
int arx_rule_startup_open(struct arx_rule_startup *);
int arx_rule_startup_enter(struct arx_rule_startup *);
int arx_rule_startup_close(struct arx_rule_startup *);

/* Fixed listener preparation never opens PF. Nonempty state is never reset. */
struct arx_rule_listener {
 int journal;
 int directory;
};
const char *arx_rule_listener_program(void);
int arx_rule_listener_open(struct arx_rule_listener *);

#endif
