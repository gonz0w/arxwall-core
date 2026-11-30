/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_STORE_V2_PLATFORM_H
#define ARX_GUARDIAN_STORE_V2_PLATFORM_H
#include "store-platform.h"
enum arx_v2_leaf { ARXV2_FORMAT, ARXV2_ENROLLMENT, ARXV2_INITIAL,
 ARXV2_VERIFIER, ARXV2_CURRENT, ARXV2_SCRATCH, ARXV2_MANIFEST,
 ARXV2_BUNDLE, ARXV2_INPUT, ARXV2_INITIAL_INPUT };
enum arx_v2_area { ARXV2_GENERATIONS, ARXV2_CONFIRMATIONS };
/* Only actual fixed directories, internally derived hex identities and leaves.
 * No external path, syscall selector, mode, flags or native authority provider. */
int arx_v2_os_area(int, enum arx_v2_area);
int arx_v2_os_area_stat(int, enum arx_v2_area, struct arx_guardian_store_metadata *);
/* First commissioning only: mkdir/open fixed area O_EXCL, or O_EXCL fixed root
 * leaf. These do not prove freshness; only the closed original-owner gate may
 * call them. Existing runtime leaf/area APIs and allowed flags stay unchanged. */
int arx_v2_os_initial_area(int, enum arx_v2_area);
int arx_v2_os_initial_leaf(int, enum arx_v2_leaf);
int arx_v2_os_generation(int, const unsigned char [32], int);
int arx_v2_os_generation_stat(int, const unsigned char [32], struct arx_guardian_store_metadata *);
int arx_v2_os_leaf(int, enum arx_v2_leaf, int);
int arx_v2_os_leaf_stat(int, enum arx_v2_leaf, struct arx_guardian_store_metadata *);
int arx_v2_os_confirmation(int, const unsigned char [32], int);
int arx_v2_os_confirmation_stat(int, const unsigned char [32], struct arx_guardian_store_metadata *);
int arx_v2_os_publish(int);
int arx_v2_os_space(int, uint64_t);
struct arx_v2_scan { void *directory; int fd, close_attempted; };
int arx_v2_os_scan(int, struct arx_v2_scan *);
/*1 bounded name,0 EOF,-1 unknown; caller caps entries and validates all names. */
int arx_v2_os_next(struct arx_v2_scan *, char [65]);
int arx_v2_os_scan_close(struct arx_v2_scan *);
int arx_v2_os_unlink(int, enum arx_v2_leaf);
int arx_v2_os_unlink_confirmation(int, const unsigned char [32]);
int arx_v2_os_rmdir(int, const unsigned char [32]);
#endif
