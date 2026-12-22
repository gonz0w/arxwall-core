/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include "boot-owner.h"
#ifdef ARX_RECOVERY_SEALED
#include "boot-seal.h"
#endif
#ifdef ARX_RUNTIME_SEALED
#include "runtime-seal.h"
#endif
#include "install.h"
#ifdef ARX_RUNTIME_SEALED
#include "network.h"
#endif
#include "run.h"
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static volatile sig_atomic_t stopping;
static void stop_requested(int signal_number)
{(void)signal_number;stopping=1;}

int main(int argc, char **argv)
{
	struct arx_guardian_install_owner owner = {
		.boot = {{{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
		    {-1, -1, ARX_GUARDIAN_PENDING_NEW}, ARX_GUARDIAN_BOOT_NEW},
		.directory = {{-1, -1, -1, -1}, ARX_GUARDIAN_STORE_NEW},
		.authority = {-1, -1, ARX_GUARDIAN_PENDING_NEW},
		.fd = {-1, -1, -1, -1, -1, -1, -1, -1}, .phase = ARX_GUARDIAN_INSTALL_NEW
	};
	struct arx_guardian_run *run = NULL;
	struct sigaction action = {0};
	int early_boot = argc == 2 && !strcmp(argv[1], "--early-boot");
#ifdef ARX_RECOVERY_SEALED
	if (!early_boot || arx_guardian_boot_owner_acquire() || arx_guardian_boot_seal_acquire()) {
		fputs("Arxwall sealed recovery prerequisites refused.\n", stderr);
		return 78;
	}
#else
	/* Both fixed gates precede signals, bootstrap, listener and source work.
	 * There is no qualified installed/hardware/old-producer factory yet. */
	if ((argc != 1 && !early_boot) || arx_guardian_installed_admission() ||
	    arx_guardian_boot_admission()) {
		fputs("Arxwall guardian unqualified; writable startup refused.\n", stderr);
		return 78;
	}
	if (arx_guardian_boot_owner_acquire()) {
		fputs("Arxwall guardian could not establish exclusive boot ownership.\n", stderr);
		return 78;
	}
#endif
	action.sa_handler = stop_requested;
	if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM, &action, NULL) ||
	    sigaction(SIGINT, &action, NULL)) return 78;
	(void)umask(077);
	if (arx_guardian_boot_owner_current() || arx_guardian_install_boot_v2(&owner)) goto retain;
	/* NEVER release/exec/serialize between protected boot and service. This
	 * SAME process retains its actual child, material, PF ticket and store. */
#if defined(ARX_RECOVERY_SEALED) && !defined(ARX_RUNTIME_SEALED)
	if (stopping) goto stop;
#else
#ifdef ARX_RUNTIME_SEALED
	if (arx_guardian_runtime_seal_acquire() || arx_network_boot(&owner)) {
		fputs("Arxwall sealed runtime prerequisites refused.\n", stderr);
		goto stop;
	}
#endif
	if (stopping || arx_guardian_run_begin(&owner, &run)) goto stop;
#endif
	if (early_boot) {
		struct sigaction ignore = {0}, previous;
		ignore.sa_handler = SIG_IGN;
		if (stopping || arx_guardian_boot_owner_current() ||
		    arx_guardian_install_service_current(&owner) || sigemptyset(&ignore.sa_mask) ||
		    sigaction(SIGPIPE, &ignore, &previous)) goto stop;
		int written = fputs("ARXBOOT01\n", stdout) != EOF && fflush(stdout) != EOF;
		if (sigaction(SIGPIPE, &previous, NULL) || !written) goto stop;
	}
	while (!stopping) {
#if defined(ARX_RECOVERY_SEALED) && !defined(ARX_RUNTIME_SEALED)
		(void)poll(NULL, 0, 1000);
#else
		if (arx_guardian_run_step(run)) break;
		if (poll(NULL, 0, 10) < 0 && !stopping) stopping = 1;
#endif
	}
stop:
	if (run != NULL) {
		(void)arx_guardian_run_stop(run);
		while (arx_guardian_run_retired(run)) {
			/* Unknown once-close/original-child custody remains here. No
			 * imported PID, broad signal, cleanup guess or automatic restart. */
			(void)arx_guardian_run_stop(run);
			(void)poll(NULL, 0, 10);
		}
	}
	(void)arx_guardian_install_release(&owner);
retain:
	if (owner.phase == ARX_GUARDIAN_INSTALL_UNSAFE) {
		fputs("Arxwall guardian ownership unresolved; recovery required.\n", stderr);
		for (;;) (void)poll(NULL, 0, 1000);
	}
	return 78; /* No forwarding, writable readiness or public API admission. */
}
