/* SPDX-License-Identifier: BSD-3-Clause
 * Independent fixed disposable caller profiles. No product decoder or header.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/utsname.h>
#ifdef ARX_PRESSURE_80
#define ARX_RELEASE "8.0"
#else
#define ARX_RELEASE "7.9"
#endif
#include <sys/resource.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define SOCKET "/home/arxwall-listener-socket/read.sock"
#define ROUNDS 32
static long long now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))_exit(1);return (long long)t.tv_sec*1000+t.tv_nsec/1000000;}
static int waitfor(int fd,short events,long long deadline){
 for(;;){long long left=deadline-now();if(left<=0)return -1;struct pollfd p={fd,events,0};int rc=poll(&p,1,(int)left);
  if(rc<0&&errno==EINTR)continue;if(rc<=0||(p.revents&POLLNVAL))return -1;return 0;}
}
static int denied(void){
 struct sockaddr_un a;memset(&a,0,sizeof(a));a.sun_family=AF_UNIX;strlcpy(a.sun_path,SOCKET,sizeof(a.sun_path));
 a.sun_len=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(a.sun_path)+1);
 long long deadline=now()+2000;int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)return 1;
 int result=1,rc=connect(fd,(struct sockaddr *)&a,a.sun_len);
 if(rc<0&&errno!=EINPROGRESS)goto done;
 if(rc<0){int error;socklen_t n=sizeof(error);if(waitfor(fd,POLLOUT,deadline)||getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)||n!=sizeof(error)||error)goto done;}
 uid_t uid;gid_t gid;if(getpeereid(fd,&uid,&gid)||uid||gid)goto done;
 for(;;){
  char byte;char control[CMSG_SPACE(64*sizeof(int))];struct iovec v={&byte,1};struct msghdr m;memset(&m,0,sizeof(m));m.msg_iov=&v;m.msg_iovlen=1;m.msg_control=control;m.msg_controllen=sizeof(control);
  if(waitfor(fd,POLLIN,deadline))goto done;
  ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
  if(n<0&&(errno==EAGAIN||errno==EINTR))continue;
  if(n<0)goto done;
  int rights=0;
  for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
   rights=1;if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS&&c->cmsg_len>=CMSG_LEN(0)){
    if(c->cmsg_len>(size_t)(control+sizeof(control)-(char *)c))goto done;
    size_t count=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);int *fds=(int *)CMSG_DATA(c);for(size_t i=0;i<count;i++)close(fds[i]);}
  }
  if(n!=0||rights||m.msg_controllen||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||now()>=deadline)goto done;
  result=0;break;
 }
 done:if(close(fd)||getdtablecount()!=3)result=1;return result;
}
int main(int argc,char **argv){
 struct utsname os;struct rlimit files={128,128},core={0,0};uid_t r,e,s;gid_t gr,ge,gs;
 int mixed=argc==3&&!strcmp(argv[2],"mixed");
 if((argc!=2&&!mixed)||getuid()||geteuid()||getgid()||getegid()||uname(&os)||strcmp(os.sysname,"OpenBSD")||strcmp(os.release,ARX_RELEASE)||strcmp(os.machine,"amd64")||getdtablecount()!=(mixed?4:3))return 1;
 if(argc==2&&!strcmp(argv[1],"preflight"))return 0;
 if(argc==2&&!strcmp(argv[1],"pipe-preflight")){
  int p[2];struct stat st;char byte;
  if(pipe(p)||p[0]!=3||p[1]!=4||fstat(p[0],&st)||!S_ISFIFO(st.st_mode)||st.st_uid||st.st_gid||(fcntl(p[0],F_GETFL)&O_ACCMODE)!=O_RDWR||write(p[1],"g",1)!=1||read(p[0],&byte,1)!=1||byte!='g'||close(p[0])||close(p[1])||getdtablecount()!=3)return 1;
  return 0;
 }
 int mode=!strcmp(argv[1],"1")?1:!strcmp(argv[1],"2")?2:!strcmp(argv[1],"3")?3:0;if(!mode)return 1;
 if(setrlimit(RLIMIT_NOFILE,&files)||setrlimit(RLIMIT_CORE,&core))return 1;
 uid_t uid=mode==3?65534:32764;gid_t gid=mode==1?65534:32764;gid_t group=65534;
 if(setgroups(mode==1?0:1,mode==1?NULL:&group)||setresgid(gid,gid,gid)||setresuid(uid,uid,uid))return 1;
 gid_t groups[2];int n=getgroups(2,groups);
 if(getresuid(&r,&e,&s)||r!=uid||e!=uid||s!=uid||getresgid(&gr,&ge,&gs)||gr!=gid||ge!=gid||gs!=gid||n!=(mode==1?0:1)||(n==1&&groups[0]!=group))return 1;
 if(mixed){struct stat st;char release;
  if(fstat(3,&st)||!S_ISFIFO(st.st_mode)||st.st_uid||st.st_gid||(fcntl(3,F_GETFL)&O_ACCMODE)!=O_RDWR)return 1;
  if(puts("READY")<0||fflush(stdout)||waitfor(3,POLLIN,now()+10000)||read(3,&release,1)!=1||release!='g'||close(3)||getdtablecount()!=3)return 1;
 }
 for(int i=0;i<ROUNDS;i++)if(denied())return 1;
 printf("{\"version\":1,\"kind\":\"independent-rule-peer-denial-probe\",\"profile\":\"openbsd-" ARX_RELEASE "-amd64\",\"mode\":%d,\"connected\":32,\"eof\":32,\"sent_bytes\":0,\"received_bytes\":0,\"identity_verified\":true,\"peer_root_verified\":true,\"bounded\":true,\"descriptors_restored\":true}\n",mode);
 return ferror(stdout)?1:0;
}
