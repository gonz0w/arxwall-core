/* SPDX-License-Identifier: BSD-3-Clause */
/* Finite expectations fixed before the adapter edit, UNCOMPILED/UNRUN:
 * - Only exact OpenBSD8.0/amd64 with all four root IDs reaches any ioctl.
 * - Empty root-anchor read, GETRULES count/ticket and PF_GET_NONE are exact.
 * - GETRULE advances the same transaction cursor and returns the kernel nr;
 *   caller comparison, not input nr or an adapter cursor, checks sequencing.
 * - SAME-ticket repeated ENOENT is EOF; EBUSY after replacement at EOF and
 *   unknown-ticket ENXIO are errors. No new GETRULES masks either failure.
 * - Anchors, anchor calls, unterminated labels and all other errors refuse;
 *   failed reads leave caller outputs intact.
 * - One explicit DIOCXEND call uses the original descriptor/ticket. An uncertain
 *   error neither retries nor clears/replaces the caller's original values.
 * Include the actual adapter with intercepted identity/uname/ioctl leaves.
 * No real PF/OS operation, positive install owner or native evidence is made.
 */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD8 amd64 target required; no host validation profile
#endif
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <net/pfvar.h>
#include <arpa/inet.h>
#include <sha2.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../install-platform.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "rule-read source expectation line %d\n", __LINE__); exit(1); } } while (0)
static uid_t real_uid, effective_uid;
static gid_t real_gid, effective_gid;
static const char *system_name = "OpenBSD", *release_name = "8.0", *machine_name = "amd64";
static int uname_error, ioctl_error, anchor_present, malformed_rule;
static unsigned ioctls, begins, reads, ends, cursor, rule_count, replaced, transaction_open;
static uint32_t returned_number;
static const int original_fd = 44;
static const uint32_t issued_ticket = 51;

static uid_t observed_getuid(void) { return real_uid; }
static uid_t observed_geteuid(void) { return effective_uid; }
static gid_t observed_getgid(void) { return real_gid; }
static gid_t observed_getegid(void) { return effective_gid; }
static int observed_uname(struct utsname *host)
{
	memset(host, 0, sizeof(*host));
	strlcpy(host->sysname, system_name, sizeof(host->sysname));
	strlcpy(host->release, release_name, sizeof(host->release));
	strlcpy(host->machine, machine_name, sizeof(host->machine));
	return uname_error ? -1 : 0;
}
static int observed_ioctl(int fd, unsigned long operation, ...)
{
	va_list ap; void *data;
	CHECK(fd == original_fd); ioctls++;
	va_start(ap, operation); data = va_arg(ap, void *); va_end(ap);
	CHECK(data != NULL);
	if (operation == DIOCGETRULESETS) {
		struct pfioc_ruleset *anchors = data, empty;
		memset(&empty, 0, sizeof(empty));
		CHECK(!memcmp(anchors, &empty, sizeof(empty)));
		if (ioctl_error) { errno = ioctl_error; return -1; }
		anchors->nr = anchor_present ? 1 : 0; return 0;
	}
	if (operation == DIOCGETRULES) {
		struct pfioc_rule *rules = data, empty;
		memset(&empty, 0, sizeof(empty)); empty.action = PF_GET_NONE;
		CHECK(!memcmp(rules, &empty, sizeof(empty))); begins++;
		if (ioctl_error) { errno = ioctl_error; return -1; }
		CHECK(!transaction_open); transaction_open = 1; cursor = 0;
		rules->ticket = issued_ticket; rules->nr = rule_count; return 0;
	}
	if (operation == DIOCGETRULE) {
		struct pfioc_rule *rule = data, empty;
		memset(&empty, 0, sizeof(empty)); empty.action = PF_GET_NONE;
		empty.ticket = rule->ticket; empty.nr = rule->nr;
		CHECK(!memcmp(rule, &empty, sizeof(empty))); reads++;
		if (ioctl_error) { errno = ioctl_error; return -1; }
		if (!transaction_open || rule->ticket != issued_ticket) { errno = ENXIO; return -1; }
		/* Retained8.0 checks active version before testing cursor EOF. */
		if (replaced) { errno = EBUSY; return -1; }
		if (cursor == rule_count) { errno = ENOENT; return -1; }
		/* nr supplied by the caller does not select the next kernel rule. */
		rule->nr = returned_number == UINT32_MAX ? cursor : returned_number;
		cursor++; memcpy(rule->rule.label, "arx_source", sizeof("arx_source"));
		if (malformed_rule == 1) rule->anchor[0] = 'a';
		if (malformed_rule == 2) rule->anchor_call[0] = 'a';
		if (malformed_rule == 3) memset(rule->rule.label, 'x', sizeof(rule->rule.label));
		return 0;
	}
	if (operation == DIOCXEND) {
		uint32_t *ticket = data; ends++;
		CHECK(*ticket == issued_ticket);
		if (ioctl_error) { errno = ioctl_error; return -1; }
		if (!transaction_open) { errno = ENXIO; return -1; }
		transaction_open = 0; return 0;
	}
	CHECK(0); return -1;
}

#define getuid observed_getuid
#define geteuid observed_geteuid
#define getgid observed_getgid
#define getegid observed_getegid
#define uname observed_uname
#define ioctl observed_ioctl
#include "../install-platform.c"

/* Only uncalled external product symbols need link stubs; each refuses and
 * cannot construct or corroborate an install/run owner. */
int arx_guardian_installed_admission(void) { return -1; }
int arx_guardian_boot_admission(void) { return -1; }
int arx_guardian_run_observation_flags(struct arx_guardian_install_owner *owner,
    const char *name, uint32_t *out)
{ (void)owner; (void)name; (void)out; return -1; }

static void reset(void)
{
	real_uid = effective_uid = real_gid = effective_gid = 0;
	system_name = "OpenBSD"; release_name = "8.0"; machine_name = "amd64";
	uname_error = ioctl_error = anchor_present = malformed_rule = 0;
	ioctls = begins = reads = ends = cursor = replaced = transaction_open = 0;
	rule_count = 2; returned_number = UINT32_MAX;
}
static void expect_guard_refusal(void)
{
	uint32_t ticket = 91, count = 92, number = 93;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES], before[sizeof(label)];
	memset(label, 0x7c, sizeof(label)); memcpy(before, label, sizeof(label));
	CHECK(arx_guardian_install_noanchors(original_fd) == -1);
	CHECK(arx_guardian_install_rules(original_fd, &ticket, &count) == -1);
	CHECK(arx_guardian_install_rule(original_fd, issued_ticket, 0, &number, label) == -1);
	CHECK(arx_guardian_install_end(original_fd, issued_ticket) == -1);
	CHECK(!ioctls && ticket == 91 && count == 92 && number == 93 && !memcmp(label, before, sizeof(label)));
}
static void guard_cases(void)
{
	for (unsigned i = 0; i < 4; i++) {
		reset();
		if (i == 0) real_uid = 1;
		if (i == 1) effective_uid = 1;
		if (i == 2) real_gid = 1;
		if (i == 3) effective_gid = 1;
		expect_guard_refusal();
	}
	const char *releases[] = {"7.9", "8.0-current", "8.00", "8.1", ""};
	for (unsigned i = 0; i < sizeof(releases)/sizeof(releases[0]); i++) {
		reset(); release_name = releases[i]; expect_guard_refusal();
	}
	reset(); system_name = "OtherBSD"; expect_guard_refusal();
	reset(); machine_name = "arm64"; expect_guard_refusal();
	reset(); uname_error = 1; expect_guard_refusal();
	reset();
 /* Final closure selects8.0 for these private guards, still DATA only. The
  * negative release/root cases above remain; no installed gate is opened. */
	CHECK(supported() && context_supported() && !ioctls);
}
static void sequential_and_eof_cases(void)
{
	uint32_t ticket, count, number = 91;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	reset(); CHECK(!arx_guardian_install_noanchors(original_fd));
	CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count));
	CHECK(ticket == issued_ticket && count == 2 && begins == 1);
	for (uint32_t i = 0; i < count; i++) {
		memset(label, 0x7c, sizeof(label));
		CHECK(arx_guardian_install_rule(original_fd, ticket, i, &number, label) == 1);
		CHECK(number == i && !memcmp(label, "arx_source", sizeof("arx_source")));
	}
	for (unsigned i = 0; i < 3; i++) {
		number = 91; memset(label, 0x7c, sizeof(label));
		CHECK(arx_guardian_install_rule(original_fd, ticket, count, &number, label) == 0);
		CHECK(number == 91 && label[0] == 0x7c && begins == 1);
	}
	replaced = 1; errno = 0;
	CHECK(arx_guardian_install_rule(original_fd, ticket, count, &number, label) == -1);
	CHECK(errno == EBUSY && begins == 1 && number == 91 && label[0] == 0x7c);
	CHECK(!arx_guardian_install_end(original_fd, ticket) && ends == 1);
	/* A successful explicit end still leaves unknown-ticket reads as errors. */
	errno = 0;
	CHECK(arx_guardian_install_rule(original_fd, ticket, count, &number, label) == -1 && errno == ENXIO);
	reset(); rule_count = 0;
	CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count) && count == 0);
	CHECK(arx_guardian_install_rule(original_fd, ticket, 0, &number, label) == 0);
	CHECK(!arx_guardian_install_end(original_fd, ticket));
	/* Input nr is not a random-access selector or an adapter-issued sequence. */
	reset(); CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count));
	CHECK(arx_guardian_install_rule(original_fd, ticket, 99, &number, label) == 1 && number == 0);
	returned_number = 17;
	CHECK(arx_guardian_install_rule(original_fd, ticket, 1, &number, label) == 1 && number == 17 && number != 1);
	CHECK(!arx_guardian_install_end(original_fd, ticket));
}
static void failure_and_end_cases(void)
{
	uint32_t ticket = issued_ticket, count = 91, number = 92;
	unsigned char label[ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	reset(); anchor_present = 1;
	CHECK(arx_guardian_install_noanchors(original_fd) == -1);
	reset(); ioctl_error = EIO;
	CHECK(arx_guardian_install_noanchors(original_fd) == -1);
	CHECK(arx_guardian_install_rules(original_fd, &ticket, &count) == -1 && ticket == issued_ticket && count == 91);
	for (unsigned i = 0; i < 3; i++) {
		reset(); CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count));
		malformed_rule = (int)i + 1; number = 92; memset(label, 0x7c, sizeof(label));
		CHECK(arx_guardian_install_rule(original_fd, ticket, 0, &number, label) == -1);
		CHECK(number == 92 && label[0] == 0x7c);
	}
	const int failures[] = {EIO, EBUSY, ENXIO, EINTR};
	for (unsigned i = 0; i < sizeof(failures)/sizeof(failures[0]); i++) {
		reset(); CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count));
		ioctl_error = failures[i]; number = 92; memset(label, 0x7c, sizeof(label));
		CHECK(arx_guardian_install_rule(original_fd, ticket, 0, &number, label) == -1);
		CHECK(errno == failures[i] && number == 92 && label[0] == 0x7c && begins == 1);
	}
	reset(); CHECK(!arx_guardian_install_rules(original_fd, &ticket, &count));
	unsigned before = ioctls; int fd = original_fd; uint32_t retained_ticket = ticket;
	ioctl_error = EIO;
	CHECK(arx_guardian_install_end(fd, retained_ticket) == -1);
	CHECK(ends == 1 && ioctls == before + 1 && begins == 1 && fd == original_fd && retained_ticket == issued_ticket && transaction_open);
	/* No retry/adopt/close occurs after uncertain end; actual owner retirement
	 * flags remain the existing install.c caller's separate responsibility. */
	reset(); errno = 0;
	CHECK(arx_guardian_install_end(original_fd, issued_ticket) == -1 && errno == ENXIO && ends == 1);
	reset();
	CHECK(arx_guardian_install_rules(original_fd, NULL, &count) == -1 && !ioctls);
	CHECK(arx_guardian_install_rules(original_fd, &ticket, NULL) == -1 && !ioctls);
	CHECK(arx_guardian_install_rule(original_fd, ticket, 0, NULL, label) == -1 && !ioctls);
	CHECK(arx_guardian_install_rule(original_fd, ticket, 0, &number, NULL) == -1 && !ioctls);
}
int main(void)
{
	guard_cases(); sequential_and_eof_cases(); failure_and_end_cases(); return 0;
}
