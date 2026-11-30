/* SPDX-License-Identifier: BSD-3-Clause */
/* Fake OS boundary linked instead of platform.c. No native effects or I/O except
 * the bounded final result. Tests call the actual production owner/gates. */
#include "../watchdog.h"
#include "../platform.h"
#include "../admission.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct {
	int period, automatic, calls, fail, adjusted, adjusted_period, automatic_drift_call;
	uint64_t now, script[2];
	unsigned script_count, script_index;
	char trace[256];
} fake;

#define CHECK(test) do { if (!(test)) { \
	fprintf(stderr, "guardian fake boundary failed at line %d\n", __LINE__); \
	exit(1); } } while (0)

static int call(char operation)
{
	CHECK(fake.calls < (int)sizeof(fake.trace) - 1);
	fake.trace[fake.calls++] = operation;
	fake.trace[fake.calls] = '\0';
	if (fake.calls == fake.automatic_drift_call)
		fake.automatic = 1;
	return fake.fail && fake.calls == fake.fail ? -1 : 0;
}

int arx_guardian_period_read(int *value)
{ if (call('p')) return -1; *value = fake.period; return 0; }
int arx_guardian_auto_read(int *value)
{ if (call('a')) return -1; *value = fake.automatic; return 0; }
int arx_guardian_period_write(int value)
{
	CHECK(value >= 0); /* Only known terminal progress4 may request zero. */
	if (call('P')) return -1;
	fake.period = fake.adjusted ? fake.adjusted_period : value;
	return 0;
}
int arx_guardian_auto_write(int value)
{
	CHECK(value == 0); /* No automatic feeder or restoration path. */
	if (call('A')) return -1;
	fake.automatic = value;
	return 0;
}
int arx_guardian_clock(uint64_t *value)
{
	if (call('C')) return -1;
	*value = fake.script_index < fake.script_count ?
	    fake.script[fake.script_index++] : fake.now;
	return 0;
}

static void reset(void)
{
	memset(&fake, 0, sizeof(fake));
	fake.automatic = 1;
}

static void trace_reset(void)
{
	fake.calls = fake.fail = 0;
	fake.automatic_drift_call = 0;
	fake.trace[0] = '\0';
	fake.script_count = fake.script_index = 0;
}

static struct arx_guardian_watchdog armed(void)
{
	struct arx_guardian_watchdog owner = {0};
	reset();
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == 0);
	CHECK(owner.phase == ARX_GUARDIAN_ARMED && owner.period == 10);
	CHECK(owner.admission_deadline == UINT64_C(120000000000));
	CHECK(!strcmp(fake.trace, "CpaAPpapaPpaC"));
	trace_reset();
	return owner;
}

static void terminal(struct arx_guardian_watchdog *owner)
{
	int calls = fake.calls;
	CHECK(arx_guardian_watchdog_arm(owner, 10, 20) == -1);
	CHECK(arx_guardian_watchdog_heartbeat(owner) == -1);
	CHECK(arx_guardian_watchdog_admit(owner) == -1);
	CHECK(arx_guardian_watchdog_progress(owner, ARX_GUARDIAN_FILE_SYNCED) == -1);
	CHECK(arx_guardian_watchdog_expire(owner) == -1);
	CHECK(fake.calls == calls);
}

static void refusal_and_arm(void)
{
	struct arx_guardian_watchdog owner = {0};
	reset();
	CHECK(arx_guardian_installed_admission() == -1);
	CHECK(arx_guardian_boot_admission() == -1);
	CHECK(arx_guardian_watchdog_arm(NULL, 10, 20) == -1);
	CHECK(arx_guardian_watchdog_arm(&owner, 0, 20) == -1);
	CHECK(arx_guardian_watchdog_arm(&owner, 21, 20) == -1);
	CHECK(fake.calls == 0);
	owner.period = 1;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1 && !fake.calls);
	for (int failure = 1; failure <= 13; failure++) {
		memset(&owner, 0, sizeof(owner)); reset(); fake.fail = failure;
		CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
		CHECK(owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	}
	memset(&owner, 0, sizeof(owner)); reset(); fake.period = 5;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
	CHECK(!strcmp(fake.trace, "Cp")); terminal(&owner);
	memset(&owner, 0, sizeof(owner)); reset(); fake.automatic = 2;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
	CHECK(!strcmp(fake.trace, "Cpa")); terminal(&owner);
	memset(&owner, 0, sizeof(owner)); reset(); fake.automatic_drift_call = 7;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
	CHECK(!strcmp(fake.trace, "CpaAPpa")); terminal(&owner);
	memset(&owner, 0, sizeof(owner)); reset(); fake.adjusted = 1; fake.adjusted_period = 12;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == 0 && owner.period == 12);
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == 0 && fake.period == 12);
	for (int actual = 0; actual <= 21; actual += 21) {
		memset(&owner, 0, sizeof(owner)); reset();
		fake.adjusted = 1; fake.adjusted_period = actual;
		CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
		CHECK(owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	}
	memset(&owner, 0, sizeof(owner)); reset(); fake.now = UINT64_MAX;
	CHECK(arx_guardian_watchdog_arm(&owner, 10, 20) == -1);
	CHECK(!strcmp(fake.trace, "C")); terminal(&owner);
}

static void deadline_and_feed(void)
{
	struct arx_guardian_watchdog owner = armed();
	CHECK(arx_guardian_watchdog_expire(&owner) == 0);
	trace_reset();
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == 0);
	CHECK(!strcmp(fake.trace, "CpaPpaC"));
	trace_reset(); fake.now = UINT64_C(120000000000);
	CHECK(arx_guardian_watchdog_admit(&owner) == -1);
	CHECK(owner.phase == ARX_GUARDIAN_RECOVERING);
	CHECK(!strcmp(fake.trace, "C")); terminal(&owner);
	owner = armed(); fake.now = UINT64_C(120000000001);
	CHECK(arx_guardian_watchdog_expire(&owner) == 1);
	CHECK(owner.phase == ARX_GUARDIAN_RECOVERING); terminal(&owner);
	owner = armed(); fake.script_count = 2;
	fake.script[0] = UINT64_C(119999999999);
	fake.script[1] = UINT64_C(120000000000);
	CHECK(arx_guardian_watchdog_admit(&owner) == -1);
	CHECK(owner.phase == ARX_GUARDIAN_RECOVERING);
	CHECK(!strcmp(fake.trace, "CpaPpaC")); terminal(&owner);
	owner = armed(); fake.now = 10;
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == 0);
	trace_reset(); fake.now = 9;
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == -1);
	CHECK(owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	for (int failure = 1; failure <= 7; failure++) {
		owner = armed(); fake.fail = failure;
		CHECK(arx_guardian_watchdog_admit(&owner) == -1);
		CHECK(owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	}
	owner = armed(); fake.period = 11;
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == -1);
	CHECK(!strcmp(fake.trace, "Cp")); terminal(&owner);
	owner = armed(); fake.automatic = 1;
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == -1);
	CHECK(!strcmp(fake.trace, "Cpa")); terminal(&owner);
	owner = armed(); fake.automatic_drift_call = 6;
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == -1);
	CHECK(!strcmp(fake.trace, "CpaPpa")); terminal(&owner);
}

static void settlement(void)
{
	struct arx_guardian_watchdog owner = armed();
	fake.now = UINT64_C(119999999999);
	CHECK(arx_guardian_watchdog_admit(&owner) == 0);
	CHECK(owner.phase == ARX_GUARDIAN_COMMITTING);
	trace_reset(); fake.now = UINT64_C(500000000000);
	CHECK(arx_guardian_watchdog_expire(&owner) == 0);
	CHECK(arx_guardian_watchdog_heartbeat(&owner) == -1);
	CHECK(arx_guardian_watchdog_admit(&owner) == -1);
	CHECK(fake.calls == 0 && owner.phase == ARX_GUARDIAN_COMMITTING);
	for (int step = 1; step <= 4; step++) {
		trace_reset(); fake.now += UINT64_C(100000000000);
		CHECK(arx_guardian_watchdog_progress(&owner,
		    (enum arx_guardian_commit_progress)step) == 0);
		CHECK(!strcmp(fake.trace, "CpaPpaC"));
		CHECK(owner.progress == (unsigned)step && owner.phase == ARX_GUARDIAN_COMMITTING);
	}
	trace_reset();
	CHECK(arx_guardian_watchdog_progress(&owner, ARX_GUARDIAN_INSTALLATION_VERIFIED) == -1);
	CHECK(!fake.calls && owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	owner = armed(); CHECK(arx_guardian_watchdog_admit(&owner) == 0); trace_reset();
	CHECK(arx_guardian_watchdog_progress(&owner, ARX_GUARDIAN_NAMESPACE_PUBLISHED) == -1);
	CHECK(!fake.calls && owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	for (int failure = 1; failure <= 7; failure++) {
		owner = armed(); CHECK(arx_guardian_watchdog_admit(&owner) == 0); trace_reset();
		fake.fail = failure;
		CHECK(arx_guardian_watchdog_progress(&owner, ARX_GUARDIAN_FILE_SYNCED) == -1);
		CHECK(owner.phase == ARX_GUARDIAN_UNSAFE); terminal(&owner);
	}
	owner = armed(); CHECK(arx_guardian_watchdog_admit(&owner) == 0);
	arx_guardian_watchdog_uncertain(&owner); terminal(&owner);
	owner = armed(); fake.now = 10;
	CHECK(arx_guardian_watchdog_admit(&owner) == 0); trace_reset(); fake.now = 9;
	CHECK(arx_guardian_watchdog_progress(&owner, ARX_GUARDIAN_FILE_SYNCED) == -1);
	CHECK(!strcmp(fake.trace, "C") && owner.phase == ARX_GUARDIAN_UNSAFE);
	terminal(&owner);
	arx_guardian_watchdog_uncertain(NULL);
}

static void known_terminal_release(void)
{
 struct arx_guardian_watchdog owner=armed();
 CHECK(arx_guardian_watchdog_current(&owner)==0);
 CHECK(arx_guardian_watchdog_release(&owner)==-1 && fake.period==10);
 fake.now=owner.admission_deadline;
 CHECK(arx_guardian_watchdog_current(&owner)==-1 && owner.phase==ARX_GUARDIAN_RECOVERING);
 CHECK(arx_guardian_watchdog_recover(&owner)==0 && arx_guardian_watchdog_recovery_settle(&owner)==0);
 for(int step=1;step<=4;step++) CHECK(arx_guardian_watchdog_progress(&owner,(enum arx_guardian_commit_progress)step)==0);
 CHECK(arx_guardian_watchdog_release(&owner)==0 && owner.phase==ARX_GUARDIAN_RELEASED && !fake.period && !fake.automatic);
 CHECK(owner.admission_deadline==UINT64_C(120000000000));
 trace_reset();CHECK(arx_guardian_watchdog_release(&owner)==-1 && !fake.calls);
 for(int failure=1;failure<=6;failure++) {
  owner=armed();CHECK(arx_guardian_watchdog_admit(&owner)==0);
  for(int step=1;step<=4;step++) CHECK(arx_guardian_watchdog_progress(&owner,(enum arx_guardian_commit_progress)step)==0);
  trace_reset();fake.fail=failure;
  CHECK(arx_guardian_watchdog_release(&owner)==-1 && owner.phase==ARX_GUARDIAN_UNSAFE);
  int calls=fake.calls;CHECK(arx_guardian_watchdog_release(&owner)==-1 && fake.calls==calls);
 }
 owner=armed();CHECK(arx_guardian_watchdog_admit(&owner)==0);trace_reset();
 CHECK(arx_guardian_watchdog_recover(&owner)==-1 && !fake.calls && owner.phase==ARX_GUARDIAN_COMMITTING);
}

int main(void)
{
	refusal_and_arm(); deadline_and_feed(); settlement(); known_terminal_release();
	puts("guardian fake-boundary checks passed; no native qualification");
	return 0;
}
