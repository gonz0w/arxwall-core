/* SPDX-License-Identifier: BSD-3-Clause
 * Owned disposable daemon/transport/confinement fixtures, not a product image.
 * Unit exercises include product code; independent native authority/status
 * oracles are separate executables and must not reuse this decoder.
 */
#define main product_main
#include "../../native/ntpd-status/reader.c"
#undef main
#include <sys/wait.h>
#include <stdio.h>

static pid_t owned;
static void cleanup(void) {
 if (owned > 0) { (void)kill(owned,SIGKILL); while (waitpid(owned,NULL,0)<0 && errno==EINTR) {} owned=0; }
}
static void check(int ok,int line) {
 if (!ok) { fprintf(stderr,"ntpd-fixture assertion line %d\n",line); exit(1); }
}
#define require(ok) check((ok),__LINE__)
static void child_drop(void) { drop(); require(identity(32764)); }
static void reap(int expected,int signal_allowed) {
 long long deadline = milliseconds()+2000; siginfo_t info; int status;
 for (;;) {
  memset(&info,0,sizeof(info));
  if (waitid(P_PID,owned,&info,WEXITED|WNOHANG|WNOWAIT)) { require(errno==EINTR);continue; }
  if (info.si_pid==owned) break;
  require(milliseconds()<deadline); (void)poll(NULL,0,5);
 }
 require(waitpid(owned,&status,WNOHANG)==owned);owned=0;
 require((WIFEXITED(status)&&WEXITSTATUS(status)==expected)||
  (signal_allowed && WIFSIGNALED(status)&&WTERMSIG(status)==SIGABRT));
}
static void initialization_case(void) {
 owned=fork();require(owned!=-1);
 if(!owned) {
  gid_t group=65533;sigset_t blocked,actual;struct sigaction action;
  int inherited=open("/dev/null",O_RDWR);require(inherited>=3);
  require(!setgroups(1,&group)&&!setenv("ARXWALL_FIXTURE_INHERITED","present",1));
  require(signal(SIGUSR1,SIG_IGN)!=SIG_ERR&&!sigemptyset(&blocked)&&!sigaddset(&blocked,SIGTERM));
  require(!sigprocmask(SIG_BLOCK,&blocked,NULL));
  initialize();
  extern char **environ;
  require(environ&&!environ[0]&&identity(0));
  errno=0;require(fcntl(inherited,F_GETFD)==-1&&errno==EBADF);
  struct stat expected,value;require(!stat("/dev/null",&expected));
  for(int fd=0;fd<3;fd++)require(!fstat(fd,&value)&&S_ISCHR(value.st_mode)&&value.st_rdev==expected.st_rdev);
  struct rlimit limit;
  require(!getrlimit(RLIMIT_NOFILE,&limit)&&limit.rlim_cur==16&&limit.rlim_max==16);
  require(!getrlimit(RLIMIT_CORE,&limit)&&!limit.rlim_cur&&!limit.rlim_max);
  require(!getrlimit(RLIMIT_DATA,&limit)&&limit.rlim_cur==8*1024*1024&&limit.rlim_max==8*1024*1024);
  require(!sigprocmask(SIG_SETMASK,NULL,&actual)&&sigismember(&actual,SIGTERM)==0);
  require(!sigaction(SIGUSR1,NULL,&action)&&action.sa_handler==SIG_DFL);
  require(!sigaction(SIGPIPE,NULL,&action)&&action.sa_handler==SIG_IGN);
  require(!sigaction(SIGTERM,NULL,&action)&&action.sa_handler==stop);
  require(!sigaction(SIGINT,NULL,&action)&&action.sa_handler==stop);
  _exit(0);
 }
 reap(0,0);
}
static void header(unsigned char *data, int kind) {
 struct imsg_hdr h={.type=IMSG_CTL_SHOW_STATUS,.len=NATIVE_FRAME,.pid=1};
 struct ctl_show_status v={.peercnt=3,.valid_peers=2,.synced=1,.stratum=2};
 if (kind==1) {v.synced=0;v.stratum=0;}
 if (kind==2) h.type=IMSG_CTL_SHOW_ALL;
 if (kind==3) h.len=NATIVE_FRAME-1;
 if (kind==4) h.len=NATIVE_FRAME|0x80000000U;
 if (kind==5) h.peerid=1;
 if (kind==6) h.pid=0;
 if (kind==7) v.synced=2;
 if (kind==8) v.valid_peers=4;
 if (kind==9) v.clock_offset=NAN;
 if (kind==10) v.clock_offset=INFINITY;
 if (kind==11) v.stratum=0;
 if (kind==12) v.constraints=2;
 if (kind==13) v.constraint_median=-1;
 if (kind==22) v.valid_sensors=1;
 if (kind==23) v.constraint_last=-1;
 if (kind==24) v.peercnt=UINT_MAX;
 if (kind==25) v.constraint_errors=UINT_MAX;
 if (kind==26) v.stratum=16;
 memset(data,0xa5,NATIVE_FRAME); /* Nonzero native padding is deliberately valid. */
 memcpy(data,&h,sizeof(h));memcpy(data+sizeof(h),&v,sizeof(v));
 data[NATIVE_FRAME-1]=0xa5;
}
static void request_read(int fd, pid_t expected) {
 struct imsg_hdr h;size_t used=0;
 while(used<sizeof(h)) {
  require(!wait_fd(fd,POLLIN,milliseconds()+1000));
  ssize_t n=read(fd,(char *)&h+used,sizeof(h)-used);
  if (n<0&&(errno==EINTR||errno==EAGAIN))continue;
  require(n>0);used+=(size_t)n;
 }
 require(h.type==10&&h.len==16&&!h.peerid&&h.pid>0&&h.pid<=INT_MAX&&(!expected||h.pid==(unsigned)expected));
}
static void reply_send(int fd,int kind) {
 unsigned char frame[NATIVE_FRAME*2];header(frame,kind);size_t size=NATIVE_FRAME;
 if (kind==14) size--;
 if (kind==15) {memcpy(frame+NATIVE_FRAME,frame,NATIVE_FRAME);size*=2;}
 if (kind==16||kind==17)return;
 if (kind==20) {require(send(fd,frame,1,0)==1);(void)poll(NULL,0,5);require(send(fd,frame+1,size-1,0)==(ssize_t)size-1);return;}
 struct iovec io={frame,size};struct msghdr msg;memset(&msg,0,sizeof(msg));msg.msg_iov=&io;msg.msg_iovlen=1;
 union{struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int))];} control;
 if (kind==18) {
  memset(&control,0,sizeof(control));msg.msg_control=control.bytes;msg.msg_controllen=sizeof(control.bytes);
  struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c->cmsg_len=CMSG_LEN(sizeof(int));c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;
  memcpy(CMSG_DATA(c),&fd,sizeof(fd));
 }
 require(sendmsg(fd,&msg,0)==(ssize_t)size);
}
static void native_cases(void) {
 for (int kind=0;kind<27;kind++) {
  int pair[2];require(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
  if (kind==19) {unsigned char b=0;require(write(pair[0],&b,1)==1);} // unsolicited before request
  owned=fork();require(owned!=-1);
  if (!owned) {
   require(!close(pair[0]));child_drop();unsigned char value=9;
   int rc=native_read(pair[1],milliseconds()+200,&value);
   if (!rc && value!=(kind==1?0:1))_exit(74);
   _exit(rc);
  }
  require(!close(pair[1]));
  if (kind!=19) {request_read(pair[0],owned);reply_send(pair[0],kind);}
  if (kind==14||kind==16)require(!shutdown(pair[0],SHUT_WR));
  int expected=(kind<=1||kind==20||kind==21)?0:kind==17?72:71;
  reap(expected,kind==18);require(!close(pair[0]));
 }
}
static void admission_cases(void) {
 for (int kind=0;kind<12;kind++) {
  int pair[2];require(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair));
  owned=fork();require(owned!=-1);
  if (!owned) {require(!close(pair[0]));child_drop();_exit(admission(pair[1],milliseconds()+200)?0:71);}
  require(!close(pair[1]));unsigned char bytes[16];memcpy(bytes,request,8);memcpy(bytes+8,request,8);size_t size=8;
  if(kind==1)size=0;
  if(kind==2)size=7;
  if(kind==3)size=9;
  if(kind==4)bytes[0]='Z';
  if(kind==5)bytes[4]=2;
  if(kind==6)bytes[5]=2;
  if(kind==7)bytes[6]=1;
  if(kind==8)size=16;
  if(kind==11)bytes[7]=1;
  if(kind==9){require(write(pair[0],bytes,1)==1);(void)poll(NULL,0,5);require(write(pair[0],bytes+1,7)==7);}
  else if(size)require(write(pair[0],bytes,size)==(ssize_t)size);
  if(kind!=10)require(!shutdown(pair[0],SHUT_WR));
  reap(kind==0||kind==9?0:71,0);require(!close(pair[0]));
 }
}
static void confinement_cases(void) {
 for(int kind=0;kind<7;kind++) {
  int pair[2];require(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
  owned=fork();require(owned!=-1);
  if(!owned) {
   close(pair[0]);child_drop();errno=0;int result=0;
   if(kind==0) result=setresuid(0,0,0);
   if(kind==1) result=open("/etc/passwd",O_RDONLY);
   if(kind==2) result=socket(AF_INET,SOCK_STREAM,0);
   if(kind==3) {pid_t unexpected=fork();if(!unexpected)_exit(74);result=unexpected;}
   if(kind==4) {char *args[]={"/usr/bin/true",NULL};char *env[]={NULL};result=execve(args[0],args,env);}
   if(kind==5) {
    struct sockaddr_un a;socket_address(&a,"/var/run/ntpd.sock");int fd=socket(AF_UNIX,SOCK_STREAM,0);
    result=fd<0?-1:connect(fd,(struct sockaddr *)&a,a.sun_len);
   }
   if(kind==6) {
    char b='x';struct iovec io={&b,1};struct msghdr m;memset(&m,0,sizeof(m));m.msg_iov=&io;m.msg_iovlen=1;
    union{struct cmsghdr align;char b[CMSG_SPACE(sizeof(int))];} c;memset(&c,0,sizeof(c));m.msg_control=c.b;m.msg_controllen=sizeof(c.b);
    struct cmsghdr *h=CMSG_FIRSTHDR(&m);h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(sizeof(int));memcpy(CMSG_DATA(h),&pair[1],sizeof(int));
    result=sendmsg(pair[1],&m,0);
   }
   _exit(result<0?0:74);
  }
  require(!close(pair[1]));reap(0,1);require(!close(pair[0]));
 }
}
static int fake_daemon(int kind, int first_valid) {
 struct stat s;errno=0;require(lstat("/var/run/arxwall-ntpd-synthetic.sock",&s)==-1&&errno==ENOENT);
 int listener=socket(AF_UNIX,SOCK_STREAM,0);require(listener>=0);
 struct sockaddr_un a;socket_address(&a,"/var/run/arxwall-ntpd-synthetic.sock");
 require(!bind(listener,(struct sockaddr *)&a,a.sun_len)&&!chmod(a.sun_path,0660)&&!listen(listener,1));
 puts("READY synthetic-daemon");fflush(stdout);
 int fd=accept(listener,NULL,NULL);require(fd>=0);require(!close(listener));
 long long limit=milliseconds()+120000;
 for(int reads=0;reads<200&&milliseconds()<limit;reads++) {
  require(!wait_fd(fd,POLLIN,limit));unsigned char byte;ssize_t n=recv(fd,&byte,1,MSG_PEEK);
  if(!n || (n<0 && errno==ECONNRESET)){require(!close(fd));return 0;}require(n==1);
  request_read(fd,0);puts("NATIVE_REQUEST 1");fflush(stdout);int actual=first_valid && reads==0?0:kind;reply_send(fd,actual);
  if(actual==18){puts("SENT_RIGHTS 1");fflush(stdout);}
  if(actual==16)require(!shutdown(fd,SHUT_WR));
  if(actual==17){(void)poll(NULL,0,1500);require(!close(fd));return 0;}
 }
 return 1;
}
int main(int argc,char **argv) {
 if(argc!=2||getuid()||geteuid())return 1;
 struct rlimit core={0,0};require(!setrlimit(RLIMIT_CORE,&core));
 require(!atexit(cleanup));signal(SIGPIPE,SIG_IGN);
 if(!strcmp(argv[1],"initialization-selftest")) {initialization_case();return 0;}
 if(!strcmp(argv[1],"selftest")) {
  initialization_case();native_cases();admission_cases();confinement_cases();
  puts("{\"version\":1,\"initialization_cases\":1,\"native_cases\":27,\"admission_cases\":12,\"confinement_cases\":7,\"actual_right_send\":true,\"owned_children_reaped\":true}");return 0;
 }
 const char *modes[]={"synced","unsynced","wrong-operation","wrong-length","fd-mark","peer-id","zero-pid","invalid-synced","invalid-count","nan","infinity","zero-stratum","invalid-constraint","negative-time","truncated","duplicate","eof","stall","rights"};
 for(unsigned i=0;i<sizeof(modes)/sizeof(modes[0]);i++){
  if(!strcmp(argv[1],modes[i]))return fake_daemon((int)i,0);
  if(!strncmp(argv[1],"flaky-",6)&&!strcmp(argv[1]+6,modes[i]))return fake_daemon((int)i,1);
 }
 return 1;
}
