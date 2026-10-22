/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_STORE_PLATFORM_H
#define ARX_GUARDIAN_STORE_PLATFORM_H
#include <stdint.h>
#include <sys/types.h>

enum arx_guardian_store_slot { ARX_GUARDIAN_ARMED_RECORD = 1, ARX_GUARDIAN_AUTHORITY_RECORD,
	ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD };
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
int arx_guardian_store_open(int, enum arx_guardian_store_slot);
ssize_t arx_guardian_store_bytes(int, unsigned char *, size_t);
int arx_guardian_store_close(int);
int arx_guardian_commit_open(int);
ssize_t arx_guardian_commit_bytes(int, const unsigned char *, size_t);
int arx_guardian_commit_file_sync(int);
int arx_guardian_commit_publish(int);
int arx_guardian_commit_directory_sync(int);
#endif
