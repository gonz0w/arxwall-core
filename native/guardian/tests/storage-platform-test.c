/* SPDX-License-Identifier: BSD-3-Clause */
/*8.0 closure expectations fixed before guard edits, UNCOMPILED/UNRUN. Include
 * actual V1/V2 adapters with every OS leaf intercepted. Fixed names/flags,
 * missing-vs-unknown lookup, bounded I/O/space and once-only scan close history
 * are source expectations, not filesystem/custody/crash-durability evidence. */
/* Prospective admitted OpenBSD8/amd64 build: compile this single translation
 * unit with the base C compiler/libc, then run its no-argument main. It includes
 * both actual adapters; do not link their .c files again. No runner integration
 * or compilation/execution is supplied by this source comment. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD8 amd64 target required; no host validation profile
#endif
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sha2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "../store-platform.h"
#include "../store-v2-platform.h"
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"storage adapter expectation line %d\n",__LINE__); exit(1); } } while (0)
static const char *release_name="8.0", *system_name="OpenBSD", *machine_name="amd64", *expected_path;
static int nonroot, uname_error, lookup_error, close_error, stream_error, io_error, mkdir_error, expected_flags;
static int returned_fd=33, marker, directory_at;
static unsigned effects, opens, closes, stream_closes, writes, syncs, renames;
static int mount_flags;
static uint64_t free_blocks=10, fragment_size=512;
static uid_t observed_getuid(void) { return nonroot==1?1:0; }
static uid_t observed_geteuid(void) { return nonroot==2?1:0; }
static gid_t observed_getgid(void) { return nonroot==3?1:0; }
static gid_t observed_getegid(void) { return nonroot==4?1:0; }
static int observed_uname(struct utsname *h)
{ memset(h,0,sizeof(*h));strlcpy(h->sysname,system_name,sizeof(h->sysname));strlcpy(h->release,release_name,sizeof(h->release));strlcpy(h->machine,machine_name,sizeof(h->machine));return uname_error?-1:0; }
static void fill_stat(struct stat *st)
{ memset(st,0,sizeof(*st));st->st_mode=S_IFREG|0400;st->st_dev=1;st->st_ino=2;st->st_nlink=1;st->st_size=368; }
static int observed_open(const char *path,int flags,...)
{ effects++;opens++;CHECK(!strcmp(path,"/")&&flags==(O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));return returned_fd; }
static int observed_openat(int dir,const char *path,int flags,...)
{ effects++;opens++;CHECK(dir==10&&expected_path&&!strcmp(path,expected_path)&&flags==expected_flags);return returned_fd; }
static int observed_fstat(int fd,struct stat *st)
{ effects++;CHECK(fd==33);fill_stat(st);return 0; }
static int observed_fstatat(int dir,const char *path,struct stat *st,int flags)
{ effects++;CHECK(dir==10&&expected_path&&!strcmp(path,expected_path)&&flags==AT_SYMLINK_NOFOLLOW);if(lookup_error){errno=lookup_error;return -1;}fill_stat(st);return 0; }
static ssize_t observed_pread(int fd,void *bytes,size_t count,off_t offset)
{ effects++;CHECK(fd==33&&bytes&&count&&count<=4096&&offset>=0);if(io_error){errno=EIO;return -1;}memset(bytes,0x3c,count);return (ssize_t)count; }
static ssize_t observed_pwrite(int fd,const void *bytes,size_t count,off_t offset)
{ effects++;writes++;CHECK(fd==33&&bytes&&count&&offset==0);return io_error?-1:(ssize_t)count; }
static int observed_close(int fd)
{ effects++;closes++;CHECK(fd==returned_fd);if(close_error){errno=EIO;return -1;}return 0; }
static int observed_fsync(int fd)
{ effects++;syncs++;CHECK(fd==10||fd==33);return io_error?-1:0; }
static int observed_renameat(int from,const char *old,int to,const char *next)
{ effects++;renames++;CHECK(from==10&&to==10&&((!strcmp(old,"authority.pending")&&!strcmp(next,"authority.record"))||(!strcmp(old,"current.pending")&&!strcmp(next,"current.record"))));return io_error?-1:0; }
static int observed_mkdirat(int dir,const char *path,mode_t mode)
{ effects++;CHECK(dir==10&&expected_path&&!strcmp(path,expected_path)&&mode==0700);return mkdir_error?-1:0; }
static DIR *observed_fdopendir(int fd)
{ effects++;CHECK(fd==33);return stream_error?NULL:(DIR *)&marker; }
static struct dirent *observed_readdir(DIR *directory)
{ static struct dirent entry;effects++;CHECK(directory==(DIR *)&marker);if(stream_error){errno=EIO;return NULL;}if(directory_at==3)return NULL;memset(&entry,0,sizeof(entry));strlcpy(entry.d_name,directory_at==0?".":directory_at==1?"..":"retained",sizeof(entry.d_name));directory_at++;return &entry; }
static int observed_closedir(DIR *directory)
{ effects++;stream_closes++;CHECK(directory==(DIR *)&marker);if(close_error){errno=EIO;return -1;}return 0; }
static int observed_fstatvfs(int fd,struct statvfs *st)
{ effects++;CHECK(fd==10);memset(st,0,sizeof(*st));st->f_frsize=fragment_size;st->f_bavail=free_blocks;return io_error?-1:0; }
static int observed_fstatfs(int fd,struct statfs *st)
{ effects++;CHECK(fd==10);memset(st,0,sizeof(*st));st->f_flags=mount_flags;return io_error?-1:0; }
static int observed_unlinkat(int dir,const char *path,int flags)
{ (void)dir;(void)path;(void)flags;CHECK(0);return -1; }
static ssize_t observed_read(int fd,void *bytes,size_t count)
{ (void)fd;(void)bytes;(void)count;CHECK(0);return -1; }
#define getuid observed_getuid
#define geteuid observed_geteuid
#define getgid observed_getgid
#define getegid observed_getegid
#define uname observed_uname
#define open observed_open
#define openat observed_openat
#define fstat observed_fstat
#define fstatat observed_fstatat
#define pread observed_pread
#define pwrite observed_pwrite
#define close observed_close
#define fsync observed_fsync
#define renameat observed_renameat
#define mkdirat observed_mkdirat
#define fdopendir observed_fdopendir
#define readdir observed_readdir
#define closedir observed_closedir
#define fstatvfs observed_fstatvfs
#define fstatfs observed_fstatfs
#define unlinkat observed_unlinkat
#define read observed_read
/* Only private identifiers are disambiguated for the two actual units. */
#define supported v1_supported
#include "../store-platform.c"
#undef supported
#define supported v2_supported
#include "../store-v2-platform.c"
#undef supported
static void reset(void)
{ release_name="8.0";system_name="OpenBSD";machine_name="amd64";expected_path=NULL;nonroot=uname_error=lookup_error=close_error=stream_error=io_error=mkdir_error=expected_flags=mount_flags=0;returned_fd=33;directory_at=0;effects=opens=closes=stream_closes=writes=syncs=renames=0;free_blocks=10;fragment_size=512; }
static void refused(void)
{ struct arx_guardian_store_metadata m;CHECK(arx_guardian_path_root()==-1&&arx_guardian_store_armed_missing(10)==-1&&arx_v2_os_area(10,ARXV2_GENERATIONS)==-1&&arx_v2_os_space(10,1)==-1&&arx_v2_os_leaf_stat(10,ARXV2_CURRENT,&m)==-1&&!effects); }
static void guard_cases(void)
{
 const char *releases[]={"7.9","8.0-current","8.1","8.00"};
 for(unsigned i=0;i<sizeof(releases)/sizeof(releases[0]);i++){reset();release_name=releases[i];refused();}
 for(int i=1;i<=4;i++){reset();nonroot=i;refused();}
 reset();system_name="OtherBSD";refused();reset();machine_name="arm64";refused();reset();uname_error=1;refused();
}
static void fixed_storage_cases(void)
{
 unsigned char bytes[4096];struct arx_guardian_store_metadata m;
 reset();CHECK(arx_guardian_path_root()==33);
 expected_path="armed.record";CHECK(arx_guardian_store_armed_missing(10)==0);
 lookup_error=ENOENT;CHECK(arx_guardian_store_armed_missing(10)==1);
 lookup_error=EACCES;CHECK(arx_guardian_store_armed_missing(10)==-1);lookup_error=0;
 CHECK(!arx_guardian_store_name(10,ARX_GUARDIAN_ARMED_RECORD,&m)&&m.size==368&&m.kind==ARX_GUARDIAN_STORE_REGULAR);
 expected_flags=O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
 CHECK(arx_guardian_store_open(10,ARX_GUARDIAN_ARMED_RECORD)==33);
 CHECK(arx_guardian_store_bytes(33,bytes,368)==368&&bytes[0]==0x3c);
 unsigned before=effects;CHECK(arx_guardian_store_bytes(33,bytes,367)==-1&&effects==before);
 CHECK(arx_guardian_initial_read(33,bytes,4096,ARX_GUARDIAN_BASELINE_MAX-4096)==4096);
 before=effects;CHECK(arx_guardian_initial_read(33,bytes,4096,ARX_GUARDIAN_BASELINE_MAX-4095)==-1&&effects==before);
 CHECK(arx_guardian_commit_bytes(33,bytes,368)==368&&!arx_guardian_commit_file_sync(33)&&!arx_guardian_commit_publish(10)&&!arx_guardian_commit_directory_sync(10));
 CHECK(writes==1&&syncs==2&&renames==1);io_error=1;CHECK(arx_guardian_commit_file_sync(33)==-1&&arx_guardian_commit_publish(10)==-1);
 reset();expected_path="current.pending";expected_flags=O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
 CHECK(arx_v2_os_leaf(10,ARXV2_SCRATCH,1)==33);CHECK(!arx_v2_os_publish(10));
 reset();expected_path="generations";expected_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
 mkdir_error=1;CHECK(arx_v2_os_initial_area(10,ARXV2_GENERATIONS)==-1&&!opens);
 reset();CHECK(!arx_v2_os_space(10,5120)&&arx_v2_os_space(10,5121)==-1);
 mount_flags=MNT_ASYNC;CHECK(arx_v2_os_space(10,1)==-1);
 mount_flags=MNT_RDONLY;CHECK(arx_v2_os_space(10,1)==-1);mount_flags=0;
 fragment_size=0;CHECK(arx_v2_os_space(10,0)==-1);fragment_size=UINT64_MAX;free_blocks=2;CHECK(arx_v2_os_space(10,1)==-1);
}
static void scan_history_cases(void)
{
 struct arx_v2_scan scan;char name[65];unsigned before;
 reset();memset(&scan,0,sizeof(scan));scan.fd=-1;expected_path=".";expected_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
 CHECK(!arx_v2_os_scan(10,&scan)&&scan.fd==33&&scan.directory==(DIR *)&marker);
 CHECK(arx_v2_os_next(&scan,name)==1&&!strcmp(name,"retained")&&arx_v2_os_next(&scan,name)==0);
 close_error=1;CHECK(arx_v2_os_scan_close(&scan)==-1&&scan.close_attempted&&scan.fd==33&&!scan.directory&&stream_closes==1&&!closes);
 before=effects;CHECK(arx_v2_os_scan_close(&scan)==-1&&arx_v2_os_next(&scan,name)==-1&&arx_v2_os_scan(10,&scan)==-1&&effects==before);
 reset();memset(&scan,0,sizeof(scan));scan.fd=-1;expected_path=".";expected_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
 CHECK(!arx_v2_os_scan(10,&scan)&&!arx_v2_os_scan_close(&scan)&&scan.close_attempted&&scan.fd==-1&&!scan.directory&&stream_closes==1&&!closes);
 reset();memset(&scan,0,sizeof(scan));scan.fd=-1;expected_path=".";expected_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;stream_error=1;
 CHECK(arx_v2_os_scan(10,&scan)==-1&&scan.fd==33&&!scan.directory);
 CHECK(!arx_v2_os_scan_close(&scan)&&scan.fd==-1&&!scan.directory&&closes==1);
 reset();memset(&scan,0,sizeof(scan));scan.fd=-1;expected_path=".";expected_flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;returned_fd=2;
 CHECK(arx_v2_os_scan(10,&scan)==-1&&scan.fd==2&&!scan.directory);
 CHECK(!arx_v2_os_scan_close(&scan)&&scan.fd==-1&&closes==1);
}
int main(void) { guard_cases();fixed_storage_cases();scan_history_cases();return 0; }
