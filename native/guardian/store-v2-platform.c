/* SPDX-License-Identifier: BSD-3-Clause */
#include "store-v2-platform.h"
#include <errno.h>
#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static int supported(void)
{
 struct utsname h;
 return !getuid()&&!geteuid()&&!getgid()&&!getegid()&&!uname(&h)&&
  !strcmp(h.sysname,"OpenBSD")&&!strcmp(h.release,"8.0")&&!strcmp(h.machine,"amd64");
}
static const char *leaf(enum arx_v2_leaf l)
{
 static const char *const names[]={"format.record","enrollment.record","initial.baseline",
  "administrator.verifier","current.record","current.pending","manifest","bundle","input","initial.input"};
 return l>=ARXV2_FORMAT&&l<=ARXV2_INITIAL_INPUT ? names[l] : NULL;
}
static int hex(const unsigned char *id,char out[65])
{
 static const char digits[]="0123456789abcdef";unsigned char any=0;
 if(!id)return -1;
 for(unsigned i=0;i<32;i++){any|=id[i];out[2*i]=digits[id[i]>>4];out[2*i+1]=digits[id[i]&15];}
 out[64]=0;return any?0:-1;
}
static int info(int dir,const char *name,struct arx_guardian_store_metadata *m)
{
 struct stat st;
 if(!supported()||!name||!m||fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW)||st.st_size<0)return -1;
 memset(m,0,sizeof(*m));m->kind=S_ISDIR(st.st_mode)?ARX_GUARDIAN_STORE_DIRECTORY:
  S_ISREG(st.st_mode)?ARX_GUARDIAN_STORE_REGULAR:ARX_GUARDIAN_STORE_OTHER;
 m->owner=st.st_uid;m->group=st.st_gid;m->mode=st.st_mode&07777;m->device=st.st_dev;
 m->inode=st.st_ino;m->size=(uint64_t)st.st_size;m->links=st.st_nlink;
 m->mtime_seconds=st.st_mtim.tv_sec;m->mtime_nanoseconds=st.st_mtim.tv_nsec;
 m->ctime_seconds=st.st_ctim.tv_sec;m->ctime_nanoseconds=st.st_ctim.tv_nsec;return 0;
}
int arx_v2_os_area(int dir,enum arx_v2_area area)
{
 if(!supported()||(area!=ARXV2_GENERATIONS&&area!=ARXV2_CONFIRMATIONS))return -1;
 return openat(dir,area==ARXV2_GENERATIONS?"generations":"confirmations",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
}
int arx_v2_os_area_stat(int dir,enum arx_v2_area area,struct arx_guardian_store_metadata *m)
{return area!=ARXV2_GENERATIONS&&area!=ARXV2_CONFIRMATIONS?-1:info(dir,area==ARXV2_GENERATIONS?"generations":"confirmations",m);}
int arx_v2_os_initial_area(int dir,enum arx_v2_area area)
{
 if(!supported()||(area!=ARXV2_GENERATIONS&&area!=ARXV2_CONFIRMATIONS))return -1;
 const char *name=area==ARXV2_GENERATIONS?"generations":"confirmations";
 if(mkdirat(dir,name,0700))return -1;
 return openat(dir,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
}
int arx_v2_os_initial_leaf(int dir,enum arx_v2_leaf which)
{
 if(!supported()||(which!=ARXV2_FORMAT&&which!=ARXV2_ENROLLMENT&&which!=ARXV2_INITIAL&&
  which!=ARXV2_VERIFIER&&which!=ARXV2_CURRENT&&which!=ARXV2_INITIAL_INPUT))return -1;
 return openat(dir,leaf(which),O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
}
int arx_v2_os_generation(int dir,const unsigned char id[32],int create)
{
 char name[65];if(!supported()||hex(id,name)||(create!=0&&create!=1))return -1;
 if(create&&mkdirat(dir,name,0700))return -1;
 return openat(dir,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
}
int arx_v2_os_generation_stat(int dir,const unsigned char id[32],struct arx_guardian_store_metadata *m)
{char n[65];return hex(id,n)?-1:info(dir,n,m);}
int arx_v2_os_leaf(int dir,enum arx_v2_leaf which,int create)
{
 const char *name=leaf(which);
 if(!supported()||!name||(create!=0&&create!=1)||
  (create&&which!=ARXV2_SCRATCH&&which!=ARXV2_MANIFEST&&which!=ARXV2_BUNDLE&&which!=ARXV2_INPUT))return -1;
 return openat(dir,name,(create?O_RDWR|O_CREAT|O_EXCL:O_RDONLY)|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
}
int arx_v2_os_leaf_stat(int dir,enum arx_v2_leaf l,struct arx_guardian_store_metadata *m)
{return info(dir,leaf(l),m);}
int arx_v2_os_confirmation(int dir,const unsigned char job[32],int create)
{
 char n[65];if(!supported()||hex(job,n)||(create!=0&&create!=1))return -1;
 return openat(dir,n,(create?O_RDWR|O_CREAT|O_EXCL:O_RDONLY)|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
}
int arx_v2_os_confirmation_stat(int dir,const unsigned char job[32],struct arx_guardian_store_metadata *m)
{char n[65];return hex(job,n)?-1:info(dir,n,m);}
int arx_v2_os_publish(int dir)
{return supported()?renameat(dir,"current.pending",dir,"current.record"):-1;}
int arx_v2_os_space(int dir,uint64_t reserve)
{
 struct statfs mount;
 struct statvfs st;
 /* The stock installer mounts the target with asynchronous metadata I/O.
  * Do not start writes that will publish durable policy authority there. */
 if(!supported()||fstatfs(dir,&mount)||(mount.f_flags&(MNT_ASYNC|MNT_RDONLY))||
  fstatvfs(dir,&st)||!st.f_frsize||
  (uint64_t)st.f_bavail>UINT64_MAX/(uint64_t)st.f_frsize)return -1;
 return (uint64_t)st.f_bavail*(uint64_t)st.f_frsize>=reserve?0:-1;
}
int arx_v2_os_scan(int dir,struct arx_v2_scan *s)
{
 if(!supported()||!s||s->directory||s->fd!=-1||s->close_attempted)return -1;
 s->fd=openat(dir,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(s->fd<3)return -1; /* Retain low owned fd, no directory stream/admission. */
 s->directory=fdopendir(s->fd);return s->directory?0:-1;
}
int arx_v2_os_next(struct arx_v2_scan *s,char name[65])
{
 struct dirent *entry;if(!supported()||!s||!s->directory||s->close_attempted||!name)return -1;
 for(;;){errno=0;entry=readdir(s->directory);if(!entry)return errno?-1:0;
  if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  size_t n=strnlen(entry->d_name,65);if(!n||n>64)return -1;memcpy(name,entry->d_name,n+1);return 1;}
}
int arx_v2_os_scan_close(struct arx_v2_scan *s)
{
 if(!supported()||!s||s->fd<0||s->close_attempted)return -1;s->close_attempted=1;
 /* closedir consumes the stream even if its final FD close fails. Keep only
  * the poisoned original descriptor history, never a freed DIR pointer. */
 DIR *directory=s->directory;s->directory=NULL;
 int r=directory?closedir(directory):close(s->fd);
 if(!r)s->fd=-1;return r;
}
int arx_v2_os_unlink(int dir,enum arx_v2_leaf which)
{
 if(!supported()||(which!=ARXV2_MANIFEST&&which!=ARXV2_BUNDLE&&which!=ARXV2_INPUT))return -1;
 return unlinkat(dir,leaf(which),0);
}
int arx_v2_os_unlink_confirmation(int dir,const unsigned char job[32])
{char n[65];return !supported()||hex(job,n)?-1:unlinkat(dir,n,0);}
int arx_v2_os_rmdir(int dir,const unsigned char id[32])
{char n[65];return !supported()||hex(id,n)?-1:unlinkat(dir,n,AT_REMOVEDIR);}
#else
/* No host surrogate, native execution or runtime override. */
int arx_v2_os_area(int d,enum arx_v2_area a){(void)d;(void)a;errno=ENOTSUP;return -1;}
int arx_v2_os_area_stat(int d,enum arx_v2_area a,struct arx_guardian_store_metadata *m){(void)d;(void)a;(void)m;return -1;}
int arx_v2_os_initial_area(int d,enum arx_v2_area a){(void)d;(void)a;return -1;}
int arx_v2_os_initial_leaf(int d,enum arx_v2_leaf l){(void)d;(void)l;return -1;}
int arx_v2_os_generation(int d,const unsigned char h[32],int c){(void)d;(void)h;(void)c;return -1;}
int arx_v2_os_generation_stat(int d,const unsigned char h[32],struct arx_guardian_store_metadata *m){(void)d;(void)h;(void)m;return -1;}
int arx_v2_os_leaf(int d,enum arx_v2_leaf l,int c){(void)d;(void)l;(void)c;return -1;}
int arx_v2_os_leaf_stat(int d,enum arx_v2_leaf l,struct arx_guardian_store_metadata *m){(void)d;(void)l;(void)m;return -1;}
int arx_v2_os_confirmation(int d,const unsigned char h[32],int c){(void)d;(void)h;(void)c;return -1;}
int arx_v2_os_confirmation_stat(int d,const unsigned char h[32],struct arx_guardian_store_metadata *m){(void)d;(void)h;(void)m;return -1;}
int arx_v2_os_publish(int d){(void)d;return -1;}
int arx_v2_os_space(int d,uint64_t r){(void)d;(void)r;return -1;}
int arx_v2_os_scan(int d,struct arx_v2_scan *s){(void)d;(void)s;return -1;}
int arx_v2_os_next(struct arx_v2_scan *s,char n[65]){(void)s;(void)n;return -1;}
int arx_v2_os_scan_close(struct arx_v2_scan *s){(void)s;return -1;}
int arx_v2_os_unlink(int d,enum arx_v2_leaf l){(void)d;(void)l;return -1;}
int arx_v2_os_unlink_confirmation(int d,const unsigned char h[32]){(void)d;(void)h;return -1;}
int arx_v2_os_rmdir(int d,const unsigned char h[32]){(void)d;(void)h;return -1;}
#endif
