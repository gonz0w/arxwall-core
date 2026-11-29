/* SPDX-License-Identifier: BSD-3-Clause */
#include "store-platform.h"
#include <errno.h>
#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/stat.h>
#include <sys/utsname.h>
#include <fcntl.h>
#include <sha2.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int supported(void)
{
	struct utsname host;
	return !getuid() && !geteuid() && !getgid() && !getegid() && !uname(&host) &&
	    !strcmp(host.sysname, "OpenBSD") && !strcmp(host.release, "8.0") && !strcmp(host.machine, "amd64");
}

static const char *name(enum arx_guardian_store_slot slot)
{
	if (slot == ARX_GUARDIAN_ARMED_RECORD) return "armed.record";
	if (slot == ARX_GUARDIAN_AUTHORITY_RECORD) return "authority.record";
	if (slot == ARX_GUARDIAN_PREPARED_AUTHORITY_RECORD) return "authority.pending";
	if (slot == ARX_GUARDIAN_INITIAL_BASELINE) return "initial.baseline";
	if (slot == ARX_GUARDIAN_ADMINISTRATOR_VERIFIER) return "administrator.verifier";
	if (slot == ARX_GUARDIAN_INITIAL_INSTALL_PF) return "initial.install.pf";
	if (slot == ARX_GUARDIAN_CANDIDATE_BASELINE) return "candidate.baseline";
	if (slot == ARX_GUARDIAN_CANDIDATE_INSTALL_PF) return "candidate.install.pf";
	return NULL;
}

static int metadata(const struct stat *st, struct arx_guardian_store_metadata *info)
{
	if (st->st_size < 0) return -1;
	memset(info, 0, sizeof(*info));
	info->kind = S_ISDIR(st->st_mode) ? ARX_GUARDIAN_STORE_DIRECTORY :
	    S_ISREG(st->st_mode) ? ARX_GUARDIAN_STORE_REGULAR : ARX_GUARDIAN_STORE_OTHER;
	info->owner = st->st_uid; info->group = st->st_gid; info->mode = st->st_mode & 07777;
	info->device = st->st_dev; info->inode = st->st_ino; info->size = (uint64_t)st->st_size;
	info->links = st->st_nlink;
	info->mtime_seconds = st->st_mtim.tv_sec; info->mtime_nanoseconds = st->st_mtim.tv_nsec;
	info->ctime_seconds = st->st_ctim.tv_sec; info->ctime_nanoseconds = st->st_ctim.tv_nsec;
	return 0;
}

static const char *component(enum arx_guardian_path_slot slot)
{
	if (slot == ARX_GUARDIAN_PATH_ETC) return "etc";
	if (slot == ARX_GUARDIAN_PATH_ARXWALL) return "arxwall";
	if (slot == ARX_GUARDIAN_PATH_POLICY_STATE) return "policy-state";
	return NULL;
}
int arx_guardian_path_root(void)
{
	if (!supported()) return -1;
	return open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot slot,
    struct arx_guardian_store_metadata *info)
{
	struct stat st;
	const char *leaf = component(slot);
	if (!supported() || leaf == NULL || info == NULL || fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW)) return -1;
	return metadata(&st, info);
}
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot slot)
{
	const char *leaf = component(slot);
	if (!supported() || leaf == NULL) return -1;
	return openat(fd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *info)
{
	struct stat st;
	if (!supported() || info == NULL || fstat(fd, &st)) return -1;
	return metadata(&st, info);
}
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot slot,
    struct arx_guardian_store_metadata *info)
{
	struct stat st;
	const char *leaf = name(slot);
	if (!supported() || leaf == NULL || info == NULL || fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW)) return -1;
	return metadata(&st, info);
}
int arx_guardian_store_armed_missing(int fd)
{
	struct stat st;
	if (!supported()) return -1;
	if (!fstatat(fd, "armed.record", &st, AT_SYMLINK_NOFOLLOW)) return 0;
	return errno == ENOENT ? 1 : -1;
}
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot slot)
{
	const char *leaf = name(slot);
	if (!supported() || leaf == NULL) return -1;
	return openat(fd, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
}
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{
	if (!supported() || bytes == NULL || count != 368) return -1;
	return pread(fd, bytes, count, 0);
}
int arx_guardian_store_close(int fd)
{
	if (!supported()) return -1;
	return close(fd);
}
int arx_guardian_commit_open(int fd)
{
	if (!supported()) return -1;
	return openat(fd, "authority.pending", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
}
ssize_t arx_guardian_commit_bytes(int fd, const unsigned char *bytes, size_t count)
{
	if (!supported() || bytes == NULL || count != 368) return -1;
	return pwrite(fd, bytes, count, 0);
}
int arx_guardian_commit_file_sync(int fd)
{
	if (!supported()) return -1;
	return fsync(fd);
}
int arx_guardian_commit_publish(int fd)
{
	if (!supported()) return -1;
	return renameat(fd, "authority.pending", fd, "authority.record");
}
int arx_guardian_commit_directory_sync(int fd)
{
	if (!supported()) return -1;
	return fsync(fd);
}
int arx_guardian_initial_absent(int fd, enum arx_guardian_store_slot slot)
{
	struct stat st;
	const char *leaf = name(slot);
	if (!supported() || leaf == NULL) return -1;
	if (!fstatat(fd, leaf, &st, AT_SYMLINK_NOFOLLOW)) return 0;
	return errno == ENOENT ? 1 : -1;
}
int arx_guardian_initial_open(int fd, enum arx_guardian_store_slot slot)
{
	if (!supported() || (slot != ARX_GUARDIAN_INITIAL_BASELINE &&
	    slot != ARX_GUARDIAN_AUTHORITY_RECORD && slot != ARX_GUARDIAN_ADMINISTRATOR_VERIFIER &&
	    slot != ARX_GUARDIAN_CANDIDATE_BASELINE && slot != ARX_GUARDIAN_ARMED_RECORD)) return -1;
	return openat(fd, name(slot), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
}
ssize_t arx_guardian_initial_write(int fd, const unsigned char *bytes, size_t count)
{
	if (!supported() || bytes == NULL || !count || count > ARX_GUARDIAN_BASELINE_MAX) return -1;
	return pwrite(fd, bytes, count, 0);
}
ssize_t arx_guardian_initial_read(int fd, unsigned char *bytes, size_t count, size_t offset)
{
	if (!supported() || bytes == NULL || !count || count > 4096 ||
	    offset > ARX_GUARDIAN_BASELINE_MAX || count > ARX_GUARDIAN_BASELINE_MAX - offset) return -1;
	return pread(fd, bytes, count, (off_t)offset);
}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash kind,
    const unsigned char *bytes, size_t count, unsigned char *digest)
{
	SHA2_CTX context;
	static const unsigned char domain[] = "arxwall-policy-v1\n";
	if (!supported() || bytes == NULL || digest == NULL || !count || count > ARX_GUARDIAN_BASELINE_MAX ||
	    (kind != ARX_GUARDIAN_INITIAL_POLICY_HASH && kind != ARX_GUARDIAN_INITIAL_BUNDLE_HASH)) return -1;
	SHA256Init(&context);
	if (kind == ARX_GUARDIAN_INITIAL_POLICY_HASH) SHA256Update(&context, domain, sizeof(domain) - 1);
	SHA256Update(&context, bytes, count);
	SHA256Final(digest, &context);
	return 0;
}
ssize_t arx_guardian_initial_input(unsigned char *bytes, size_t count)
{
	if (!supported() || bytes == NULL || !count || count > 4096) return -1;
	return read(STDIN_FILENO, bytes, count);
}
#else
/* Source fallback cannot touch real host descriptors or a surrogate store. */
int arx_guardian_path_root(void) { errno = ENOTSUP; return -1; }
int arx_guardian_path_name(int fd, enum arx_guardian_path_slot slot,
    struct arx_guardian_store_metadata *info)
{ (void)fd; (void)slot; (void)info; errno = ENOTSUP; return -1; }
int arx_guardian_path_open(int fd, enum arx_guardian_path_slot slot)
{ (void)fd; (void)slot; errno = ENOTSUP; return -1; }
int arx_guardian_store_stat(int fd, struct arx_guardian_store_metadata *info)
{ (void)fd; (void)info; errno = ENOTSUP; return -1; }
int arx_guardian_store_name(int fd, enum arx_guardian_store_slot slot,
    struct arx_guardian_store_metadata *info)
{ (void)fd; (void)slot; (void)info; errno = ENOTSUP; return -1; }
int arx_guardian_store_armed_missing(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_store_open(int fd, enum arx_guardian_store_slot slot)
{ (void)fd; (void)slot; errno = ENOTSUP; return -1; }
ssize_t arx_guardian_store_bytes(int fd, unsigned char *bytes, size_t count)
{ (void)fd; (void)bytes; (void)count; errno = ENOTSUP; return -1; }
int arx_guardian_store_close(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_commit_open(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
ssize_t arx_guardian_commit_bytes(int fd, const unsigned char *bytes, size_t count)
{ (void)fd; (void)bytes; (void)count; errno = ENOTSUP; return -1; }
int arx_guardian_commit_file_sync(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_commit_publish(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_commit_directory_sync(int fd)
{ (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_initial_absent(int fd, enum arx_guardian_store_slot slot)
{ (void)fd; (void)slot; errno = ENOTSUP; return -1; }
int arx_guardian_initial_open(int fd, enum arx_guardian_store_slot slot)
{ (void)fd; (void)slot; errno = ENOTSUP; return -1; }
ssize_t arx_guardian_initial_write(int fd, const unsigned char *bytes, size_t count)
{ (void)fd; (void)bytes; (void)count; errno = ENOTSUP; return -1; }
ssize_t arx_guardian_initial_read(int fd, unsigned char *bytes, size_t count, size_t offset)
{ (void)fd; (void)bytes; (void)count; (void)offset; errno = ENOTSUP; return -1; }
int arx_guardian_initial_digest(enum arx_guardian_initial_hash kind,
    const unsigned char *bytes, size_t count, unsigned char *digest)
{ (void)kind; (void)bytes; (void)count; (void)digest; errno = ENOTSUP; return -1; }
ssize_t arx_guardian_initial_input(unsigned char *bytes, size_t count)
{ (void)bytes; (void)count; errno = ENOTSUP; return -1; }
#endif
