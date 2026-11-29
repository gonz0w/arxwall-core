/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_STORE_PLATFORM_H
#define ARX_GUARDIAN_STORE_PLATFORM_H
#include <stdint.h>
#include <sys/types.h>

enum arx_guardian_store_slot { ARX_GUARDIAN_ARMED_RECORD = 1, ARX_GUARDIAN_AUTHORITY_RECORD,
	ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD, ARX_GUARDIAN_INITIAL_BASELINE,
	ARX_GUARDIAN_ADMINISTRATOR_VERIFIER, ARX_GUARDIAN_INITIAL_INSTALL_PF,
	ARX_GUARDIAN_CANDIDATE_BASELINE, ARX_GUARDIAN_CANDIDATE_INSTALL_PF };
enum arx_guardian_store_kind { ARX_GUARDIAN_STORE_OTHER = 0,
	ARX_GUARDIAN_STORE_DIRECTORY, ARX_GUARDIAN_STORE_REGULAR };
enum arx_guardian_path_slot { ARX_GUARDIAN_PATH_ETC = 1,
	ARX_GUARDIAN_PATH_ARXWALL, ARX_GUARDIAN_PATH_POLICY_STATE };
struct arx_guardian_store_metadata {
	enum arx_guardian_store_kind kind;
	uint32_t owner, group, mode;
	uint64_t device, inode, size, links;
	int64_t mtime_seconds, ctime_seconds;
	long mtime_nanoseconds, ctime_nanoseconds;
};
/* Fixed private syscall boundaries. No arbitrary path or cleanup API. */
int arx_guardian_path_root(void);
int arx_guardian_path_name(int, enum arx_guardian_path_slot,
    struct arx_guardian_store_metadata *);
int arx_guardian_path_open(int, enum arx_guardian_path_slot);
int arx_guardian_store_stat(int, struct arx_guardian_store_metadata *);
int arx_guardian_store_name(int, enum arx_guardian_store_slot,
    struct arx_guardian_store_metadata *);
/* One fixed name only: 1 for actual ENOENT, 0 for any existing object, -1 for
 * unknown. Absence is not fresh-target custody or old-writer retirement. */
int arx_guardian_store_armed_missing(int);
int arx_guardian_store_open(int, enum arx_guardian_store_slot);
ssize_t arx_guardian_store_bytes(int, unsigned char *, size_t);
int arx_guardian_store_close(int);
int arx_guardian_commit_open(int);
ssize_t arx_guardian_commit_bytes(int, const unsigned char *, size_t);
int arx_guardian_commit_file_sync(int);
int arx_guardian_commit_publish(int);
int arx_guardian_commit_directory_sync(int);
/* Fixed first-commission placement; never a freshness or target-owner issuer. */
#define ARX_GUARDIAN_BASELINE_MAX (24U + (256U + 64U + 1024U + 2048U) * 1024U)
enum arx_guardian_initial_hash { ARX_GUARDIAN_INITIAL_POLICY_HASH = 1,
	ARX_GUARDIAN_INITIAL_BUNDLE_HASH };
int arx_guardian_initial_absent(int, enum arx_guardian_store_slot);
int arx_guardian_initial_open(int, enum arx_guardian_store_slot);
ssize_t arx_guardian_initial_write(int, const unsigned char *, size_t);
ssize_t arx_guardian_initial_read(int, unsigned char *, size_t, size_t);
int arx_guardian_initial_digest(enum arx_guardian_initial_hash,
    const unsigned char *, size_t, unsigned char *);
ssize_t arx_guardian_initial_input(unsigned char *, size_t);
#endif
