/* SPDX-License-Identifier: BSD-3-Clause */
#include "run-platform.h"
#include "admission.h"
#if defined(__OpenBSD__) && defined(__amd64__)
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <string.h>
#include <unistd.h>
_Static_assert(sizeof(uid_t)==sizeof(uint32_t)&&sizeof(gid_t)==sizeof(uint32_t),"fixed peer identity widths");

static int supported(void)
{
 struct utsname u;
 return arx_guardian_installed_admission()||arx_guardian_boot_admission()||
  getuid()||geteuid()||getgid()||getegid()||uname(&u)||strcmp(u.sysname,"OpenBSD")||strcmp(u.release,"8.0")?-1:0;
}
static int role(uint32_t *uid,uint32_t *gid)
{
 struct passwd *p=getpwnam("_arxcore");struct group *g;
 if(!p||!p->pw_name||strcmp(p->pw_name,"_arxcore")||!p->pw_uid||!p->pw_gid||
  p->pw_uid==(uid_t)-1||p->pw_gid==(gid_t)-1||p->pw_uid==65534||p->pw_gid==65534||
  (p->pw_uid>=32764&&p->pw_uid<=32767)||(p->pw_gid>=32764&&p->pw_gid<=32767)||
  !p->pw_dir||strcmp(p->pw_dir,"/var/empty")||!p->pw_shell||strcmp(p->pw_shell,"/sbin/nologin"))return -1;
 *uid=p->pw_uid;*gid=p->pw_gid;p=getpwuid(*uid);
 if(!p||!p->pw_name||strcmp(p->pw_name,"_arxcore")||p->pw_uid!=*uid||p->pw_gid!=*gid)return -1;
 g=getgrnam("_arxcore");if(!g||!g->gr_name||strcmp(g->gr_name,"_arxcore")||g->gr_gid!=*gid||!g->gr_mem||g->gr_mem[0])return -1;
 g=getgrgid(*gid);if(!g||!g->gr_name||strcmp(g->gr_name,"_arxcore")||g->gr_gid!=*gid)return -1;
 static const char *const other[]={"_arxcmp","_arxverify"};
 for(unsigned i=0;i<2;i++){p=getpwnam(other[i]);if(!p||!p->pw_uid||!p->pw_gid||p->pw_uid==*uid||p->pw_gid==*gid)return -1;}
 return 0;
}
static int directory(const struct stat *s,uint32_t gid,mode_t mode)
{return S_ISDIR(s->st_mode)&&!s->st_uid&&s->st_gid==gid&&(s->st_mode&07777)==mode;}
static int runtime_close(struct arx_guardian_run_io *o)
{
 if(o->runtime<0||o->runtime_closed)return 0;
 if(o->close_attempted&8U)return -1;
 if(o->runtime==o->directory||o->runtime==o->listener||o->runtime==o->peer){o->unsafe=1;return -1;}
 o->close_attempted|=8U;
 if(close(o->runtime)){o->unsafe=1;return -1;}
 o->runtime_closed=1;return 0;/* Retain the original number; it is no longer live. */
}
static int prepare_directory(struct arx_guardian_run_io *o)
{
 static const char *const parents[]={"/","/var","/var/run"};
 struct stat before[3],observed,named,opened;
 for(unsigned i=0;i<3;i++)if(lstat(parents[i],&before[i])||!directory(&before[i],0,0755))return -1;
 o->runtime=open("/var/run",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(o->runtime<3||fstat(o->runtime,&observed)||!directory(&observed,0,0755)||
  observed.st_dev!=before[2].st_dev||observed.st_ino!=before[2].st_ino)return -1;
 if(fstatat(o->runtime,"arxwall-guardian",&named,AT_SYMLINK_NOFOLLOW)){
  if(errno!=ENOENT)return -1;
  o->creation_attempted=1;o->created=-1;
  if(mkdirat(o->runtime,"arxwall-guardian",0700))return -1;
  o->created=1;
  if(fstatat(o->runtime,"arxwall-guardian",&named,AT_SYMLINK_NOFOLLOW)||!directory(&named,0,0700))return -1;
 }else if(!directory(&named,o->gid,0750))return -1;
 o->directory=openat(o->runtime,"arxwall-guardian",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(o->directory<3||o->directory==o->runtime||fstat(o->directory,&opened)||
  !directory(&opened,o->created?0:o->gid,o->created?0700:0750)||
  opened.st_dev!=named.st_dev||opened.st_ino!=named.st_ino)return -1;
 if(o->created&&(fchown(o->directory,0,o->gid)||fchmod(o->directory,0750)))return -1;
 if(fstat(o->directory,&observed)||!directory(&observed,o->gid,0750)||
  observed.st_dev!=opened.st_dev||observed.st_ino!=opened.st_ino||
  fstatat(o->runtime,"arxwall-guardian",&named,AT_SYMLINK_NOFOLLOW)||!directory(&named,o->gid,0750)||
  named.st_dev!=observed.st_dev||named.st_ino!=observed.st_ino||
  lstat("/var/run/arxwall-guardian",&named)||!directory(&named,o->gid,0750)||
  named.st_dev!=observed.st_dev||named.st_ino!=observed.st_ino)return -1;
 for(unsigned i=0;i<3;i++)if(lstat(parents[i],&named)||!directory(&named,0,0755)||
  named.st_dev!=before[i].st_dev||named.st_ino!=before[i].st_ino)return -1;
 if(fstat(o->runtime,&named)||!directory(&named,0,0755)||
  named.st_dev!=before[2].st_dev||named.st_ino!=before[2].st_ino)return -1;
 o->directory_device=(uint64_t)observed.st_dev;o->directory_inode=(uint64_t)observed.st_ino;o->directory_ready=1;
 /* Known parent retirement precedes socket creation. On uncertain close both
  * original numbers and the actual created child remain held, never retried. */
 return runtime_close(o);
}
static int parent_current(struct arx_guardian_run_io *o)
{
 struct stat held,named;
 if(o->runtime<3||!o->runtime_closed||!(o->close_attempted&8U)||!o->directory_ready||
  o->directory<3||fstat(o->directory,&held)||lstat("/var/run/arxwall-guardian",&named)||
  !directory(&held,o->gid,0750)||!directory(&named,o->gid,0750)||held.st_dev!=named.st_dev||held.st_ino!=named.st_ino||
  (uint64_t)held.st_dev!=o->directory_device||(uint64_t)held.st_ino!=o->directory_inode)return -1;
 return 0;
}
static int name_current(struct arx_guardian_run_io *o)
{
 struct stat n;struct sockaddr_un address;socklen_t size=sizeof(address),kind_size=sizeof(int);int kind;
 memset(&address,0,sizeof(address));
 return parent_current(o)||fstatat(o->directory,"intent.sock",&n,AT_SYMLINK_NOFOLLOW)||!S_ISSOCK(n.st_mode)||
  n.st_uid||n.st_gid!=o->gid||(n.st_mode&07777)!=0660||n.st_nlink!=1||
  (uint64_t)n.st_dev!=o->socket_device||(uint64_t)n.st_ino!=o->socket_inode||o->listener<3||
  getsockopt(o->listener,SOL_SOCKET,SO_TYPE,&kind,&kind_size)||kind_size!=sizeof(int)||kind!=SOCK_STREAM||
  getsockname(o->listener,(struct sockaddr *)&address,&size)||size>sizeof(address)||
  size<offsetof(struct sockaddr_un,sun_path)+sizeof(ARX_GUARDIAN_INTENT_PATH)||
  address.sun_family!=AF_UNIX||memcmp(address.sun_path,ARX_GUARDIAN_INTENT_PATH,sizeof(ARX_GUARDIAN_INTENT_PATH))?-1:0;
}
int arx_guardian_run_io_open(struct arx_guardian_run_io *o)
{
 struct stat n;struct sockaddr_un address;mode_t mask;int bound;
 if(supported()||!o||o->attempted||o->runtime!=-1||o->directory!=-1||o->listener!=-1||o->peer!=-1||
  o->runtime_closed||o->creation_attempted||o->created||o->directory_ready||o->close_attempted)return -1;
 o->attempted=1;
 if(role(&o->uid,&o->gid)||prepare_directory(o)||parent_current(o))return -1;
 if(!fstatat(o->directory,"intent.sock",&n,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return -1;
 o->listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(o->listener<3||o->listener==o->directory)return -1;
 memset(&address,0,sizeof(address));address.sun_family=AF_UNIX;address.sun_len=sizeof(address);
 memcpy(address.sun_path,ARX_GUARDIAN_INTENT_PATH,sizeof(ARX_GUARDIAN_INTENT_PATH));
 mask=umask(077);o->bound=-1;bound=bind(o->listener,(struct sockaddr *)&address,sizeof(address));(void)umask(mask);
 if(bound)return -1; /* An uncertain/failed bind cannot adopt a now-present name. */
 if(parent_current(o)||fstatat(o->directory,"intent.sock",&n,AT_SYMLINK_NOFOLLOW)||!S_ISSOCK(n.st_mode)||
  n.st_uid||n.st_nlink!=1)return -1;
 o->socket_device=(uint64_t)n.st_dev;o->socket_inode=(uint64_t)n.st_ino;
 if(chown(ARX_GUARDIAN_INTENT_PATH,0,o->gid)||chmod(ARX_GUARDIAN_INTENT_PATH,0660)||name_current(o)||listen(o->listener,1))return -1;
 o->bound=1;return 0;
}
static int peer_current(struct arx_guardian_run_io *o)
{
 uid_t u;gid_t g;uint32_t uid,gid;
 return !o||o->unsafe||o->peer<3||(o->close_attempted&4U)||role(&uid,&gid)||uid!=o->uid||gid!=o->gid||
  name_current(o)||getpeereid(o->peer,&u,&g)||u!=o->uid||g!=o->gid?-1:0;
}
int arx_guardian_run_io_flags(struct arx_guardian_run_io *o,const char *name,uint32_t *out)
{
 struct ifreq r;size_t n;
 if(out)*out=0;
 if(!out||!name||supported()||!o||o->unsafe||o->bound!=1||o->listener<3||
  (o->close_attempted&2U)||name_current(o)||(n=strnlen(name,IFNAMSIZ))==0||n>=IFNAMSIZ)return -1;
 memset(&r,0,sizeof(r));memcpy(r.ifr_name,name,n);
 if(ioctl(o->listener,SIOCGIFXFLAGS,&r)||name_current(o))return -1;
 *out=(uint32_t)(unsigned short)r.ifr_flags;return 0;
}
int arx_guardian_run_io_accept(struct arx_guardian_run_io *o)
{
 if(supported()||!o||!o->attempted||o->unsafe||o->bound!=1||o->listener<3||o->peer!=-1||name_current(o))return -1;
 int fd=accept4(o->listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
 if(fd<0)return errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR?0:-1;
 o->peer=fd;o->close_attempted&=~4U;
 if(fd<3||fd==o->directory||fd==o->listener||peer_current(o))return -1;
 return 1;
}
ssize_t arx_guardian_run_io_read(struct arx_guardian_run_io *o,unsigned char *bytes,size_t n)
{
 union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(0)];} control;
 struct iovec iov={bytes,n};struct msghdr m;ssize_t r;
 if(!bytes||!n||n>ARX_GUARDIAN_INTENT_IO_MAX||supported()||peer_current(o))return -1;
 memset(&m,0,sizeof(m));memset(&control,0,sizeof(control));m.msg_iov=&iov;m.msg_iovlen=1;
 m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
 r=recvmsg(o->peer,&m,MSG_DONTWAIT);
 if(r<0)return errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR?-2:-1;
 if(m.msg_controllen||(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)))return -1;
 return r;
}
ssize_t arx_guardian_run_io_write(struct arx_guardian_run_io *o,const unsigned char *bytes,size_t n)
{
 if(!bytes||!n||n>ARX_GUARDIAN_INTENT_IO_MAX||supported()||peer_current(o))return -1;
 ssize_t r=send(o->peer,bytes,n,MSG_NOSIGNAL|MSG_DONTWAIT);
 return r<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)?-2:r;
}
static int close_one(struct arx_guardian_run_io *o,int *fd,unsigned bit)
{
 if(*fd<0)return 0;if(o->close_attempted&bit)return -1;
 if((!o->runtime_closed&&*fd==o->runtime)||(fd!=&o->directory&&*fd==o->directory)||(fd!=&o->listener&&*fd==o->listener)||
  (fd!=&o->peer&&*fd==o->peer)){o->unsafe=1;return -1;}
 o->close_attempted|=bit;if(close(*fd)){o->unsafe=1;return -1;}*fd=-1;return 0;
}
int arx_guardian_run_io_close_peer(struct arx_guardian_run_io *o)
{return !o?-1:close_one(o,&o->peer,4U);}
int arx_guardian_run_io_stop(struct arx_guardian_run_io *o)
{
 int bad;if(!o)return -1;
 /* An uncertain create/partial new directory is retained, never repaired or
  * removed. In particular keep its original parent and child association. */
 bad=o->created<0||(o->created&&!o->directory_ready);
 if(close_one(o,&o->peer,4U))bad=1;
 if(o->bound&&!o->name_retired){
  if(bad||o->name_attempted||o->bound!=1){o->unsafe=1;bad=1;}
  else{o->name_attempted=1;if(name_current(o)||unlinkat(o->directory,"intent.sock",0)){o->unsafe=1;bad=1;}
   else o->name_retired=1;}
 }
 if(close_one(o,&o->listener,2U))bad=1;
 if(!bad&&runtime_close(o))bad=1;
 if(!bad&&close_one(o,&o->directory,1U))bad=1;
 return bad?-1:0;
}
int arx_guardian_run_io_retired(const struct arx_guardian_run_io *o)
{return !o||o->unsafe||(o->runtime>=0&&!o->runtime_closed)||o->created<0||(o->created&&!o->directory_ready)||
 o->directory>=0||o->listener>=0||o->peer>=0||(o->bound&&!o->name_retired)?-1:0;}
#else
int arx_guardian_run_io_open(struct arx_guardian_run_io *o){(void)o;return -1;}
int arx_guardian_run_io_accept(struct arx_guardian_run_io *o){(void)o;return -1;}
ssize_t arx_guardian_run_io_read(struct arx_guardian_run_io *o,unsigned char *b,size_t n){(void)o;(void)b;(void)n;return -1;}
ssize_t arx_guardian_run_io_write(struct arx_guardian_run_io *o,const unsigned char *b,size_t n){(void)o;(void)b;(void)n;return -1;}
int arx_guardian_run_io_close_peer(struct arx_guardian_run_io *o){(void)o;return -1;}
int arx_guardian_run_io_stop(struct arx_guardian_run_io *o){(void)o;return -1;}
int arx_guardian_run_io_retired(const struct arx_guardian_run_io *o){(void)o;return -1;}
int arx_guardian_run_io_flags(struct arx_guardian_run_io *o,const char *n,uint32_t *out)
{(void)o;(void)n;if(out)*out=0;return -1;}
#endif
