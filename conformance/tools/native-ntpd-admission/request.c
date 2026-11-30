/* SPDX-License-Identifier: BSD-3-Clause */
/* Independent fixed-path disposable requester. Never linked into a product. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void need(int ok) { if (!ok) _exit(1); }
static long long now(void) {
 struct timespec t;need(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (long long)t.tv_sec*1000+t.tv_nsec/1000000;
}
static void ready(int fd,short events,long long deadline) {
 for (;;) {
  long long left=deadline-now();need(left>0);
  struct pollfd p={fd,events,0};int n=poll(&p,1,(int)left);
  if(n<0&&errno==EINTR)continue;
  need(n==1&&!(p.revents&POLLNVAL));return;
 }
}
static void identity(const char *name) {
 uid_t uid;gid_t gid;int group=0;
 if(!strcmp(name,"allowed")){uid=65534;gid=65534;}
 else if(!strcmp(name,"root")){uid=0;gid=0;}
 else if(!strcmp(name,"wrong-uid-primary")){uid=65533;gid=65534;}
 else if(!strcmp(name,"wrong-uid-supplementary")){uid=65533;gid=65533;group=1;}
 else if(!strcmp(name,"wrong-gid")){uid=65534;gid=65533;group=1;}
 else _exit(1);
 uid_t r,e,s;gid_t gr,ge,gs,g[2];
 need(!getresuid(&r,&e,&s)&&!getresgid(&gr,&ge,&gs)&&r==uid&&e==uid&&s==uid&&gr==gid&&ge==gid&&gs==gid);
 int n=getgroups(2,g);need(n==group&&(!group||g[0]==65534));
}
static ssize_t rights(int fd,const void *data,size_t length,int right,int count) {
 int values[128];for(int i=0;i<count;i++)values[i]=right;
 union{struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(values))];}control;
 memset(&control,0,sizeof(control));struct iovec io={(void *)data,length};struct msghdr m;
 memset(&m,0,sizeof(m));m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=CMSG_SPACE(count*sizeof(int));
 struct cmsghdr *c=CMSG_FIRSTHDR(&m);need(c!=NULL);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));
 memcpy(CMSG_DATA(c),values,count*sizeof(int));return sendmsg(fd,&m,MSG_DONTWAIT);
}
static void preflight(void) {
 identity("root");struct rlimit files={256,256};need(!setrlimit(RLIMIT_NOFILE,&files));
 int right=open("/dev/null",O_RDONLY|O_CLOEXEC);need(right>=0);
 for(int count=1;count<=125;count+=124) {
  int pair[2];need(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
  need(rights(pair[0],"x",1,right,count)==1);
  union{struct cmsghdr align;unsigned char bytes[CMSG_SPACE(128*sizeof(int))];}control;
  char b;struct iovec io={&b,1};struct msghdr m;memset(&m,0,sizeof(m));memset(&control,0,sizeof(control));
  m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
  need(recvmsg(pair[1],&m,MSG_DONTWAIT)==1&&b=='x'&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));
  struct cmsghdr *c=CMSG_FIRSTHDR(&m);
  need(c&&c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len==CMSG_LEN(count*sizeof(int))&&CMSG_NXTHDR(&m,c)==NULL);
  int values[128];memcpy(values,CMSG_DATA(c),count*sizeof(int));for(int i=0;i<count;i++)need(values[i]>=0&&!close(values[i]));
  errno=0;need(rights(pair[0],"x",1,right,128)==-1&&errno==E2BIG);
  need(!close(pair[0])&&!close(pair[1]));
 }
 need(!close(right));puts("{\"version\":1,\"kind\":\"ntpd-admission-rights-preflight\",\"one_round_trip\":true,\"rights_125_round_trip\":true,\"rights_128_e2big\":true}");
}
int main(int argc,char **argv) {
 struct utsname u;need(!uname(&u)&&!strcmp(u.sysname,"OpenBSD")&&!strcmp(u.release,"7.9")&&!strcmp(u.machine,"amd64"));
 need(signal(SIGPIPE,SIG_IGN)!=SIG_ERR);
 if(argc==2&&!strcmp(argv[1],"selftest")){need(!getuid()&&!geteuid()&&!getgid()&&!getegid()&&!setgroups(0,NULL));preflight();return 0;}
 need(argc==3);const char *profile=argv[1],*mode=argv[2];identity(profile);
 const char *names[]={"peer","empty","version","operation","reserved","truncated","extra","duplicate","no-eof","slow-partial","rights-one","rights-125"};
 int known=0;for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++)known|=!strcmp(mode,names[i]);need(known);
 need((!strcmp(mode,"peer")) == (strcmp(profile,"allowed") != 0)); /* peer-only for wrong identities */
 unsigned char data[16]={'A','X','N','T',1,1,0,0};size_t length=8,wrote=0;int sent=0,early=0;
 if(!strcmp(mode,"empty"))length=0;
 if(!strcmp(mode,"version"))data[4]=2;
 if(!strcmp(mode,"operation"))data[5]=2;
 if(!strcmp(mode,"reserved"))data[7]=1;
 if(!strcmp(mode,"truncated"))length=7;
 if(!strcmp(mode,"extra")){data[8]='!';length=9;}
 if(!strcmp(mode,"duplicate")){memcpy(data+8,data,8);length=16;}
 if(!strcmp(mode,"slow-partial"))length=4;
 struct stat before,after;const char *path="/var/run/arxwall-ntpd-status/read.sock";
 need(!lstat(path,&before)&&S_ISSOCK(before.st_mode)&&before.st_uid==0&&before.st_gid==65534&&(before.st_mode&07777)==0660&&before.st_nlink==1);
 int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);need(fd>=0);
 struct sockaddr_un a;memset(&a,0,sizeof(a));a.sun_family=AF_UNIX;need(strlcpy(a.sun_path,path,sizeof(a.sun_path))<sizeof(a.sun_path));
 a.sun_len=offsetof(struct sockaddr_un,sun_path)+strlen(a.sun_path)+1;long long start=now(),deadline=start+2500;
 if(connect(fd,(struct sockaddr *)&a,a.sun_len)){need(errno==EINPROGRESS);ready(fd,POLLOUT,deadline);int error;socklen_t size=sizeof(error);need(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)&&size==sizeof(error)&&!error);}
 uid_t uid;gid_t gid;need(!getpeereid(fd,&uid,&gid)&&!uid&&!gid&&!lstat(path,&after)&&before.st_dev==after.st_dev&&before.st_ino==after.st_ino&&before.st_mode==after.st_mode&&before.st_uid==after.st_uid&&before.st_gid==after.st_gid);
 if(!strcmp(mode,"rights-one")||!strcmp(mode,"rights-125")) {
  sent=!strcmp(mode,"rights-one")?1:125;int right=open("/dev/null",O_RDONLY|O_CLOEXEC);need(right>=0);
  need(rights(fd,data,length,right,sent)==(ssize_t)length&&!close(right));wrote=length;
 }else {
  while(wrote<length){ready(fd,POLLOUT,deadline);ssize_t n=send(fd,data+wrote,length-wrote,MSG_DONTWAIT);if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
   if(n<0&&!strcmp(mode,"peer")&&(errno==EPIPE||errno==ECONNRESET)){early=1;break;}
   need(n>0);wrote+=n;
  }
 }
 if(!early&&strcmp(mode,"no-eof")&&strcmp(mode,"slow-partial")){int rc=shutdown(fd,SHUT_WR);need(rc==0||errno==ENOTCONN||errno==EPIPE);if(rc&& !strcmp(mode,"peer"))early=1;}
 ready(fd,POLLIN,deadline);char b;struct iovec io={&b,1};struct msghdr m;union{struct cmsghdr align;unsigned char bytes[CMSG_SPACE(128*sizeof(int))];}control;
 memset(&m,0,sizeof(m));memset(&control,0,sizeof(control));m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
 ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT);
 const char *closure=n==0?"eof":"reset";
 need(((n==0&&m.msg_controllen==0&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)))||(n==-1&&errno==ECONNRESET))&&now()<deadline&&!close(fd));
 if(!strcmp(mode,"peer"))need((wrote==8&&!early)||((wrote==0||wrote==8)&&early&&now()-start<500));
 printf("{\"version\":1,\"kind\":\"ntpd-admission-refusal\",\"profile\":\"%s\",\"mode\":\"%s\",\"connected\":true,\"identity_checked\":true,\"sent_rights\":%d,\"sent_bytes\":%zu,\"early_close\":%s,\"bytes_received\":0,\"closure\":\"%s\",\"elapsed_ms\":%lld}\n",profile,mode,sent,wrote,early?"true":"false",closure,now()-start);
 return fflush(stdout)||ferror(stdout)?1:0;
}
