/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_COMMISSION_V2_H
#define ARX_GUARDIAN_COMMISSION_V2_H
#include "store-open.h"
#include "store-v2-platform.h"
#include <stddef.h>

/* Private fixed original commissioning operation; memory state is not target
 * freshness/compiler custody, and no caller flag can open admission. */
enum arx_guardian_v2_commission_phase {
 ARX_GUARDIAN_V2_COMMISSION_NEW = 0,
 ARX_GUARDIAN_V2_COMMISSION_UNSAFE,
 ARX_GUARDIAN_V2_COMMISSION_STORAGE_PREPARED
};
#define ARX_GUARDIAN_V2_COMMISSION_FILES 7U
#define ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES 3U
#define ARX_GUARDIAN_V2_COMMISSION_SCANS 6U
struct arx_guardian_v2_commission_file {
 int writer,reader;
 unsigned char writer_close_attempted,reader_close_attempted;
 unsigned char writer_closed,reader_closed;
};
struct arx_guardian_v2_commission_directory {
 int fd;
 unsigned char close_attempted,closed;
};
struct arx_guardian_v2_commission_owner {
 struct arx_guardian_store_owner directory;
 struct arx_guardian_v2_commission_file files[ARX_GUARDIAN_V2_COMMISSION_FILES];
 struct arx_guardian_v2_commission_directory directories[ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES];
 struct arx_v2_scan scans[ARX_GUARDIAN_V2_COMMISSION_SCANS];
 enum arx_guardian_v2_commission_phase phase;
};
#define ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER {-1,-1,0,0,0,0}
#define ARX_GUARDIAN_V2_COMMISSION_DIRECTORY_INITIALIZER {-1,0,0}
#define ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER {NULL,-1,0}
/* Initialize a NEW C lifetime only. Never reassign this over an attempted owner. */
#define ARX_GUARDIAN_V2_COMMISSION_INITIALIZER { \
 .directory={{-1,-1,-1,-1},ARX_GUARDIAN_STORE_NEW}, \
 .files={ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_FILE_INITIALIZER}, \
 .directories={ARX_GUARDIAN_V2_COMMISSION_DIRECTORY_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_DIRECTORY_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_DIRECTORY_INITIALIZER}, \
 .scans={ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER, \
 ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER,ARX_GUARDIAN_V2_COMMISSION_SCAN_INITIALIZER}, \
 .phase=ARX_GUARDIAN_V2_COMMISSION_NEW }

int arx_guardian_v2_commission(struct arx_guardian_v2_commission_owner *,
    const unsigned char instance[32], const unsigned char initial_record[368],
    const unsigned char verifier[104], const unsigned char *, size_t);
/* Exact NEW memory availability only; no target/compiler/freshness proof. */
int arx_guardian_v2_commission_available(const struct arx_guardian_v2_commission_owner *);
/* Resource-only:0 means NEW or every acquired reference known retired.
 * It never reports successful storage, freshness, target handoff or activation. */
int arx_guardian_v2_commission_retired(const struct arx_guardian_v2_commission_owner *);
#endif
