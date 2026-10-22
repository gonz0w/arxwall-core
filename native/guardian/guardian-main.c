/* SPDX-License-Identifier: BSD-3-Clause */
#include "admission.h"
#include <stdio.h>

int main(void)
{
	if (arx_guardian_installed_admission()) {
		fputs("Arxwall guardian unqualified; writable startup refused.\n", stderr);
		return 78;
	}
	return 78; /* No positive installed runner exists. */
}
