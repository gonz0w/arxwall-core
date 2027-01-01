/* SPDX-License-Identifier: BSD-3-Clause */
#include "startup.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#ifdef ARX_RULE_STARTUP_TEST
#define JAIL "/home/arxwall-startup/jail"
#define OWNER_DIR "/home/arxwall-startup/owner"
#else
#define JAIL "/var/empty/arxwall-rule"
#define OWNER_DIR "/var/run/arxwall-rule"
#endif

/* Paths are build-time constants. Each ancestor is opened relative to an owned
 * directory descriptor; O_NOFOLLOW alone covers only the final component. */
static int directory(const char *path) {
	char copy[PATH_MAX], *part, *next;
	int fd, child;
	struct stat st;
	if (!path || path[0] != '/' || strlcpy(copy, path + 1, sizeof(copy)) >= sizeof(copy)) return -1;
	fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd == -1) return -1;
	part = copy;
	for (;;) {
		if (fstat(fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid || st.st_gid ||
		    (st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID | S_ISVTX))) break;
		if (!*part) return fd;
		next = strchr(part, '/');
		if (next) *next = '\0';
		if (!strcmp(part, ".") || !strcmp(part, "..") || !*part) break;
		child = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (close(fd)) { if (child >= 0) (void)close(child); return -1; }
		if (child == -1) return -1;
		fd = child;
		part = next ? next + 1 : part + strlen(part);
	}
	(void)close(fd);
	return -1;
}

static int bytes(int fd, void *data, size_t count, off_t offset) {
	ssize_t n;
	do { n = pread(fd, data, count, offset); } while (n == -1 && errno == EINTR);
	return n == (ssize_t)count;
}

/* Bounded native ELF inspection before any worker runtime is executed. This
 * validates a static executable's shape, not a signature or trusted provenance. */
/* Static PIE carries self-relocation metadata, but no interpreter or library
 * dependency. This profile is only for the new base-C connected entry. */
static int relocations(int fd, const Elf64_Phdr *ph) {
	Elf64_Dyn item;
	if (!ph->p_filesz || ph->p_filesz % sizeof(item) ||
	    ph->p_filesz > 512 * sizeof(item) || ph->p_filesz > ph->p_memsz) return 0;
	for (uint64_t offset = 0; offset < ph->p_filesz; offset += sizeof(item)) {
		if (!bytes(fd, &item, sizeof(item), (off_t)(ph->p_offset + offset))) return 0;
		if (item.d_tag == DT_NULL) return 1;
		if (item.d_tag == DT_NEEDED || item.d_tag == DT_TEXTREL ||
		    item.d_tag == 0x7ffffffd || item.d_tag == 0x7fffffff) return 0; /* AUXILIARY/FILTER */
	}
	return 0;
}

static int executable(int fd, const struct stat *st, int pie) {
	Elf64_Ehdr eh;
	Elf64_Phdr ph;
	uint64_t total = (uint64_t)st->st_size;
	int load = 0, entry = 0, dynamic = 0;
	if (total < sizeof(eh) || total > 64 * 1024 * 1024 || !bytes(fd, &eh, sizeof(eh), 0) ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_ident[EI_VERSION] != EV_CURRENT ||
	    eh.e_version != EV_CURRENT || eh.e_type != (pie ? ET_DYN : ET_EXEC) || eh.e_machine != EM_X86_64 ||
	    eh.e_ehsize != sizeof(eh) || eh.e_phentsize != sizeof(ph) || !eh.e_phnum || eh.e_phnum > 128 ||
	    eh.e_phoff < sizeof(eh) || eh.e_phoff > total ||
	    (uint64_t)eh.e_phnum * sizeof(ph) > total - eh.e_phoff) return 0;
	for (unsigned i = 0; i < eh.e_phnum; i++) {
		if (!bytes(fd, &ph, sizeof(ph), (off_t)(eh.e_phoff + i * sizeof(ph))) ||
		    ph.p_type == PT_INTERP || ph.p_offset > total ||
		    ph.p_filesz > total - ph.p_offset) return 0;
		if (ph.p_type == PT_DYNAMIC && (!pie || ++dynamic != 1 || !relocations(fd, &ph))) return 0;
		if (ph.p_type == PT_LOAD) {
			if (ph.p_filesz > ph.p_memsz || ph.p_memsz > UINT64_MAX - ph.p_vaddr) return 0;
			load = 1;
			if ((ph.p_flags & PF_X) && eh.e_entry >= ph.p_vaddr && eh.e_entry - ph.p_vaddr < ph.p_memsz) entry = 1;
		}
	}
	return load && entry && (!pie || dynamic == 1);
}

static int image(int jail, const char *name, int pie) {
	struct stat before, after;
	int fd, valid;
	/* Refuse FIFO/device before opening it. Ancestors prevent non-root replacement. */
	if (fstatat(jail, name, &before, AT_SYMLINK_NOFOLLOW) ||
	    !S_ISREG(before.st_mode) || before.st_uid || before.st_gid ||
	    (before.st_mode & 07777) != 0555 || before.st_nlink != 1) return 0;
	fd = openat(jail, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (fd == -1) return 0;
	valid = !fstat(fd, &after) && before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
	    before.st_mode == after.st_mode && before.st_uid == after.st_uid && before.st_gid == after.st_gid &&
	    before.st_nlink == after.st_nlink && before.st_size == after.st_size && executable(fd, &after, pie);
	if (close(fd)) valid = 0;
	return valid;
}

static int contents(int jail) {
	int fd = fcntl(jail, F_DUPFD_CLOEXEC, 3), count = 0, valid = 1;
	DIR *dir;
	struct dirent *de;
	if (fd == -1) return 0;
	dir = fdopendir(fd);
	if (!dir) { (void)close(fd); return 0; }
	rewinddir(dir);
	errno = 0;
	while ((de = readdir(dir))) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
		if (strcmp(de->d_name, "worker") || ++count > 1) { valid = 0; break; }
	}
	if (errno || count != 1) valid = 0;
	if (closedir(dir)) valid = 0;
	return valid;
}

int arx_rule_startup_close(struct arx_rule_startup *state) {
	int failed = 0;
	if (state->jail >= 0 && close(state->jail)) failed = 1;
	if (state->owner >= 0 && close(state->owner)) failed = 1;
	state->jail = state->owner = -1;
	return failed ? -1 : 0;
}

int arx_rule_startup_open(struct arx_rule_startup *state) {
	struct utsname host;
	struct stat before, after;
	int dir = -1;
	state->jail = state->owner = -1;
#if !defined(__OpenBSD__) || !defined(__amd64__)
	return -1;
#endif
	if (getuid() || geteuid() || uname(&host) ||
	    !arx_rule_profile(host.sysname, host.release, host.machine)) goto fail;
	dir = directory(OWNER_DIR);
	if (dir == -1 || fstat(dir, &before) || (before.st_mode & 07777) != 0700 ||
	    fstatat(dir, "owner.lock", &before, AT_SYMLINK_NOFOLLOW) || !S_ISREG(before.st_mode) ||
	    before.st_uid || before.st_gid || (before.st_mode & 07777) != 0600 ||
	    before.st_nlink != 1 || before.st_size) goto fail;
	/* Never create, truncate, remove, or replace this operator-provisioned inode. */
	state->owner = openat(dir, "owner.lock", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
	if (state->owner == -1 || fstat(state->owner, &after) ||
	    before.st_dev != after.st_dev || before.st_ino != after.st_ino ||
	    before.st_mode != after.st_mode || after.st_uid || after.st_gid || after.st_nlink != 1 || after.st_size ||
	    flock(state->owner, LOCK_EX | LOCK_NB)) goto fail;
	if (close(dir)) { dir = -1; goto fail; }
	dir = -1;
	state->jail = directory(JAIL);
	if (state->jail == -1 || fstat(state->jail, &after) ||
	    ((after.st_mode & 07777) != 0755 && (after.st_mode & 07777) != 0555) ||
	    !contents(state->jail) || !image(state->jail, "worker", 0)) goto fail;
	return 0;
fail:
	if (dir >= 0) (void)close(dir);
	(void)arx_rule_startup_close(state);
	return -1;
}

int arx_rule_startup_enter(struct arx_rule_startup *state) {
	struct stat st;
	if (state->jail < 0 || state->owner < 0 || fstat(state->jail, &st) || st.st_uid || st.st_gid ||
	    ((st.st_mode & 07777) != 0755 && (st.st_mode & 07777) != 0555) ||
	    !contents(state->jail) || !image(state->jail, "worker", 0) ||
	    fchdir(state->jail) || chroot(".") || chdir("/")) return -1;
	int fd = state->jail;
	state->jail = -1;
	/* No outside directory descriptor/cwd survives. Parent retains only the
 * regular lock capability; every child must close it before exec. */
	return close(fd);
}

#ifdef ARX_RULE_LISTENER_TEST
#define LISTENER_PARENT "/home"
#define LISTENER_LEAF "arxwall-listener-socket"
#define LISTENER_STATE "/home/arxwall-listener-state"
#define LISTENER_BIN "/home/arxwall-listener-bin"
#else
#define LISTENER_PARENT "/var/run"
#define LISTENER_LEAF "arxwall-rule-read"
#define LISTENER_STATE "/var/db/arxwall-rule"
#define LISTENER_BIN "/usr/libexec"
#endif

const char *arx_rule_listener_program(void) {
 return LISTENER_BIN "/arxwall-rule-read";
}

int arx_rule_listener_open(struct arx_rule_listener *state) {
 struct utsname host;
 struct stat before,after;
 int dir = -1;
 state->journal = state->directory = -1;
#if !defined(__OpenBSD__) || !defined(__amd64__)
 return -1;
#endif
 if (getuid() || geteuid() || getgid() || getegid() || uname(&host) ||
     !arx_rule_profile(host.sysname, host.release, host.machine)) goto fail;
 dir = directory(LISTENER_BIN);
 if (dir == -1 || !image(dir,"arxwall-rule-read",1) || close(dir)) goto fail;
 dir = directory(LISTENER_STATE);
 if (dir == -1 || fstat(dir,&before) || (before.st_mode & 07777) != 0700 ||
     fstatat(dir,"dispatch.state",&before,AT_SYMLINK_NOFOLLOW) ||
     !S_ISREG(before.st_mode) || before.st_uid || before.st_gid ||
     (before.st_mode & 07777) != 0600 || before.st_nlink != 1 || before.st_size) goto fail;
 state->journal = openat(dir,"dispatch.state",O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if (state->journal == -1 || fstat(state->journal,&after) || before.st_dev != after.st_dev ||
     before.st_ino != after.st_ino || before.st_mode != after.st_mode || after.st_uid || after.st_gid ||
     after.st_nlink != 1 || after.st_size || flock(state->journal,LOCK_EX|LOCK_NB) ||
     fstat(state->journal,&after) || after.st_size) goto fail;
 if (close(dir)) {dir = -1;goto fail;}
 dir = directory(LISTENER_PARENT);
 if (dir == -1) goto fail;
 state->directory = openat(dir,LISTENER_LEAF,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if (state->directory == -1 || fstat(state->directory,&after) || !S_ISDIR(after.st_mode) ||
     after.st_uid || after.st_gid != 65534 || (after.st_mode & 07777) != 0710) goto fail;
 errno = 0;
 if (!fstatat(state->directory,"read.sock",&after,AT_SYMLINK_NOFOLLOW) || errno != ENOENT) goto fail;
 if (close(dir)) {dir = -1;goto fail;}
 return 0;
fail:
 if (dir >= 0) (void)close(dir);
 if (state->journal >= 0) (void)close(state->journal);
 if (state->directory >= 0) (void)close(state->directory);
 state->journal = state->directory = -1;
 return -1;
}
