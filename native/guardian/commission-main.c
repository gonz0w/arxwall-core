/* SPDX-License-Identifier: BSD-3-Clause */
#include "initial.h"
#include "commission-v2.h"
#include "commission-grant.h"
#ifdef ARX_COMMISSION_SEALED
#include "commission-owned.h"
#endif
#include <stdio.h>
#include <unistd.h>

#ifdef ARX_COMMISSIONED_BOOT
#include <sys/wait.h>
#include <sys/mount.h>
#include <errno.h>

static int prepare_target(void)
{
	pid_t child = fork();
	if (child < 0)
		return -1;
	if (!child) {
		closefrom(3);
		char *const args[] = {"/bin/sh", "/usr/local/share/arxwall/commission-setup.sh", NULL};
		char *const environment[] = {"PATH=/bin:/sbin:/usr/bin:/usr/sbin", "LC_ALL=C", NULL};
		execve(args[0], args, environment);
		_exit(78);
	}
	int status;
	pid_t result;
	do {
		result = waitpid(child, &status, 0);
	} while (result < 0 && errno == EINTR);
	return result == child && WIFEXITED(status) && !WEXITSTATUS(status) ?
	    arx_guardian_installer_grant_current() : -1;
}
#endif

int main(int argc, char **argv)
{
	struct arx_guardian_initial_owner owner = {
		{{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW}, -1, 0, ARX_GUARDIAN_INITIAL_NEW
	};
	struct arx_guardian_v2_commission_owner v2 = ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;
	(void)argv;
#ifdef ARX_COMMISSION_SEALED
	int failed = 1;
	if (argc == 1 && !arx_guardian_installer_grant_acquire()) {
		fputs("Arxwall retained the live installer grant.\n", stderr);
		if (
#ifdef ARX_COMMISSIONED_BOOT
		    !prepare_target() &&
#endif
		    !arx_guardian_commission_owned_prepare()) {
			fputs("Arxwall verified the original compiler output.\n", stderr);
			failed = arx_guardian_commission_owned_entry(&owner, &v2) ||
#ifdef ARX_COMMISSIONED_BOOT
			    unmount("/var/db/bootweave-probe", 0) ||
#endif
			    arx_guardian_installer_grant_complete();
		}
		if (failed && !arx_guardian_v2_commission_retired(&v2))
			(void)arx_guardian_installer_grant_release();
	}
	if (failed) {
#else
	if (argc == 1 && !arx_guardian_observe_installer_grant())
		fputs("Arxwall observed a live installer grant for this target root.\n", stderr);
	if (argc != 1 || arx_guardian_commission_entry_v2(&owner, &v2)) {
#endif
		fputs("Arxwall initial storage preparation refused.\n", stderr);
		/* Keep the SAME actual owner if any new V2 descriptor/scan retirement
		 * is unknown. No retry/reset, partial-state cleanup or image handoff. */
		if (arx_guardian_v2_commission_retired(&v2))
			for (;;) (void)pause();
		return 78;
	}
#ifdef ARX_COMMISSION_SEALED
	fputs("Arxwall prepared initial policy storage.\n", stderr);
#endif
	/* Storage preparation only; no installed map/producer/forwarding admission. */
	return 0;
}
