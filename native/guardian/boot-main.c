/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include <stdio.h>

int main(void)
{
	if (arx_guardian_boot_admission()) {
		fputs("Arxwall policy boot gate unqualified; forwarding admission refused.\n", stderr);
		return 78;
	}
	return 78; /* Never changes forwarding, PF, boot records or watchdogs. */
}
