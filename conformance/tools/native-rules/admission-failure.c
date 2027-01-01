/* SPDX-License-Identifier: BSD-3-Clause
 * Independent fixed disposable admission requests; no product parser linkage.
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
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stddef.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define SOCKET "/home/arxwall-listener-socket/read.sock"
static long long now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))_exit(1);return (long long)t.tv_sec*1000+t.tv_nsec/1000000;}
static int waitfor(int fd,short events,long long deadline){
 for(;;){long long left=deadline-now();if(left<=0)return -1;struct pollfd p={fd,events,0};int rc=poll(&p,1,(int)left);
  if(rc<0&&errno==EINTR)continue;if(rc<=0||(p.revents&POLLNVAL))return -1;return 0;}
}
static int rights_preflight(void){
 int pair[2],source;char byte='g';struct rlimit files={256,256};
 if(setrlimit(RLIMIT_NOFILE,&files)||socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)||(source=open("/dev/null",O_RDONLY|O_CLOEXEC))<0)return 1;
 union {struct cmsghdr alignment;char bytes[CMSG_SPACE(128*sizeof(int))];} control;
 struct iovec io={&byte,1};struct msghdr m;memset(&m,0,sizeof(m));memset(&control,0,sizeof(control));m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
 struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(128*sizeof(int));int *fds=(int *)CMSG_DATA(c);for(int i=0;i<128;i++)fds[i]=source;
 errno=0;if(sendmsg(pair[0],&m,0)!=-1||errno!=E2BIG)return 1;
 m.msg_controllen=CMSG_SPACE(125*sizeof(int));c->cmsg_len=CMSG_LEN(125*sizeof(int));
 if(sendmsg(pair[0],&m,0)!=1)return 1;
 memset(&m,0,sizeof(m));memset(&control,0,sizeof(control));m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
 if(waitfor(pair[1],POLLIN,now()+2000)||recvmsg(pair[1],&m,MSG_CMSG_CLOEXEC)!=1||byte!='g'||m.msg_flags&(MSG_CTRUNC|MSG_TRUNC))return 1;
 c=CMSG_FIRSTHDR(&m);if(!c||CMSG_NXTHDR(&m,c)||c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||c->cmsg_len!=CMSG_LEN(125*sizeof(int))||getdtablecount()!=131)return 1;
 fds=(int *)CMSG_DATA(c);for(int i=0;i<125;i++)if(close(fds[i]))return 1;
 if(close(source)||close(pair[0])||close(pair[1])||getdtablecount()!=3)return 1;
 return 0;
}

int main(int argc,char **argv){
 struct utsname os;struct rlimit files={256,256},core={0,0};uid_t r,e,s;gid_t gr,ge,gs;
 if(argc!=2||getuid()||geteuid()||getgid()||getegid()||uname(&os)||strcmp(os.sysname,"OpenBSD")||strcmp(os.release,ARX_RELEASE)||strcmp(os.machine,"amd64")||getdtablecount()!=3)return 1;
 if(!strcmp(argv[1],"preflight"))return 0;
 if(!strcmp(argv[1],"rights-preflight"))return rights_preflight();
 int mode=0;for(int i=1;i<=8;i++){char literal[2]={(char)('0'+i),0};if(!strcmp(argv[1],literal))mode=i;}if(!mode)return 1;
 if(signal(SIGPIPE,SIG_IGN)==SIG_ERR)return 1;
 if(setrlimit(RLIMIT_NOFILE,&files)||setrlimit(RLIMIT_CORE,&core)||setgroups(0,NULL)||setresgid(65534,65534,65534)||setresuid(65534,65534,65534))return 1;
 if(getresuid(&r,&e,&s)||r!=65534||e!=65534||s!=65534||getresgid(&gr,&ge,&gs)||gr!=65534||ge!=65534||gs!=65534||getgroups(0,NULL)!=0)return 1;
 struct sockaddr_un a;memset(&a,0,sizeof(a));a.sun_family=AF_UNIX;strlcpy(a.sun_path,SOCKET,sizeof(a.sun_path));
 a.sun_len=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+strlen(a.sun_path)+1);
 long long begin=now(),deadline=begin+6000;int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)return 1;
 int rc=connect(fd,(struct sockaddr *)&a,a.sun_len);if(rc<0&&errno!=EINPROGRESS)return 1;
 if(rc<0){int error;socklen_t n=sizeof(error);if(waitfor(fd,POLLOUT,deadline)||getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)||n!=sizeof(error)||error)return 1;}
 uid_t uid;gid_t gid;if(getpeereid(fd,&uid,&gid)||uid||gid)return 1;
 const char *request="{\"version\":1,\"operation\":\"pf-rules\"}";
 if(mode==1)request="";
 if(mode==2)request="{\"version\":2,\"operation\":\"pf-rules\"}";
 if(mode==3)request="{\"version\":1,\"version\":1,\"operation\":\"pf-rules\"}";
 if(mode==4)request="{\"version\":1,\"operation\":\"pf-rules\"}x";
 char oversized[130];if(mode==5){memset(oversized,'x',129);memcpy(oversized,request,strlen(request));oversized[129]=0;request=oversized;}
 size_t bytes=strlen(request);int rights=mode==6?1:mode==7?125:0;
 if(bytes){
  union {struct cmsghdr alignment;char bytes[CMSG_SPACE(128*sizeof(int))];} control;
  struct iovec io={(void *)request,bytes};struct msghdr m;memset(&m,0,sizeof(m));m.msg_iov=&io;m.msg_iovlen=1;
  int supplied=-1;if(rights){supplied=open("/dev/null",O_RDONLY|O_CLOEXEC);if(supplied<0)return 1;memset(&control,0,sizeof(control));m.msg_control=control.bytes;m.msg_controllen=CMSG_SPACE(rights*sizeof(int));struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(rights*sizeof(int));int *fds=(int *)CMSG_DATA(c);for(int i=0;i<rights;i++)fds[i]=supplied;}
  if(waitfor(fd,POLLOUT,deadline)||sendmsg(fd,&m,0)!=(ssize_t)bytes)return 1;
  if(supplied>=0&&close(supplied))return 1;
 }
 int reset=0;
 if(mode!=8&&shutdown(fd,SHUT_WR))return 1;
 for(;;){
  char byte;union {struct cmsghdr alignment;char bytes[CMSG_SPACE(128*sizeof(int))];} control;
  struct iovec io={&byte,1};struct msghdr m;memset(&m,0,sizeof(m));m.msg_iov=&io;m.msg_iovlen=1;m.msg_control=control.bytes;m.msg_controllen=sizeof(control.bytes);
  if(waitfor(fd,POLLIN,deadline))return 1;
  ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
  /* Only the known full-receiver-table rejection may reset queued data.
   * All other errors/bytes/control/truncation refuse. */
  if(n<0&&mode==7&&errno==ECONNRESET&&now()<deadline){reset=1;break;}
  if(n!=0||m.msg_controllen||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)||now()>=deadline)return 1;
  break;
 }
 if(mode==8&&now()-begin<2500)return 1;
 if(close(fd)||getdtablecount()!=3)return 1;
 printf("{\"version\":1,\"kind\":\"independent-rule-admission-failure-probe\",\"profile\":\"openbsd-" ARX_RELEASE "-amd64\",\"mode\":%d,\"sent_bytes\":%zu,\"sent_rights\":%d,\"write_eof\":%s,\"received_bytes\":0,\"received_rights\":0,\"eof\":%s,\"reset\":%s,\"identity_verified\":true,\"peer_root_verified\":true,\"bounded\":true,\"descriptors_restored\":true}\n",mode,bytes,rights,mode==8?"false":"true",reset?"false":"true",reset?"true":"false");
 return ferror(stdout)?1:0;
}
