/* SPDX-License-Identifier: BSD-3-Clause
 * Independent disposable process fixtures and KERN_PROC count oracle.
 * No Core header, parser, assertion or process-control API is used.
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <signal.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/wait.h>
#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define DIR "/home/arxwall-conformance"
#define JAIL "/arxwall-service-jail"
#define CAP 16384
static const char *names[]={"dhcpd","dhcpleased","iked","nsd","ntpd","rad","relayd","slaacd","sshd","syslogd","unbound","unwind"};
static struct kinfo_proc records[CAP];
static pid_t owned[5], owner, checker;
static volatile sig_atomic_t interrupted;
static void interrupt(int sig){(void)sig;interrupted=1;if(getpid()!=owner)return;for(int i=0;i<5;i++)if(owned[i]>0)kill(owned[i],SIGKILL);if(checker>0)kill(checker,SIGTERM);}
static void cleanup(void) {if(getpid()!=owner)return;for(int i=0;i<5;i++)if(owned[i]>0){kill(owned[i],SIGKILL);while(waitpid(owned[i],NULL,0)<0 && errno==EINTR){};}}
#define check(x) do {if(!(x)){fprintf(stderr,"independent fixture failure line %d\n",__LINE__);exit(1);}} while(0)
static void drop(void){check(!setgroups(0,NULL)&&!setresgid(32767,32767,32767)&&!setresuid(32767,32767,32767));}
static void counts(void){
 int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0,sizeof(struct kinfo_proc),CAP};size_t size=sizeof(records);
 check(getuid()==32767 && geteuid()==32767);check(!pledge("stdio ps",NULL));
 check(!sysctl(mib,6,records,&size,NULL,0)&&size&&size<sizeof(records)&&size%sizeof(records[0])==0);
 unsigned n[12]={0},t[12]={0},z[12]={0};
 for(size_t i=0;i<size/sizeof(records[0]);i++)for(int j=0;j<12;j++)if(!strcmp(records[i].p_comm,names[j])){n[j]++;t[j]+=records[i].p_stat==SSTOP;z[j]+=records[i].p_stat==SDEAD;}
 printf("{\"version\":1,\"kind\":\"independent-kern-proc-counts\",\"items\":[");
 for(int j=0;j<12;j++)printf("%s{\"name\":\"%s\",\"observed\":%u,\"stopped\":%u,\"zombie\":%u}",j?",":"",names[j],n[j],t[j],z[j]);puts("]}");
}
int main(int argc,char **argv){
 char *const env[]={"PATH=/bin:/usr/bin:/sbin:/usr/sbin","LANG=C","LC_ALL=C","GOMAXPROCS=4",NULL};
 if(argc==2&&!strcmp(argv[1],"hold")){for(;;)pause();}
 if(argc==2&&!strcmp(argv[1],"exit"))return 0;
 if(argc==2&&!strcmp(argv[1],"counts")){counts();return 0;}
 if(argc==2&&!strcmp(argv[1],"prepare")){struct stat s;check(geteuid()==0&&!stat("/dev/null",&s));check(!mknod(JAIL "/dev/null",S_IFCHR|0666,s.st_rdev));check(!chmod(JAIL "/dev/null",0666));return 0;}
 check(argc==2&&!strcmp(argv[1],"run")&&getuid()==0&&geteuid()==0);
 int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0,sizeof(struct kinfo_proc),CAP};size_t size=sizeof(records);check(!sysctl(mib,6,records,&size,NULL,0)&&size&&size<sizeof(records));
 for(size_t i=0;i<size/sizeof(records[0]);i++)check(strcmp(records[i].p_comm,"relayd"));
 owner=getpid();check(!atexit(cleanup));struct sigaction action;memset(&action,0,sizeof(action));action.sa_handler=interrupt;sigemptyset(&action.sa_mask);check(!sigaction(SIGTERM,&action,NULL)&&!sigaction(SIGINT,&action,NULL)&&!sigaction(SIGALRM,&action,NULL));alarm(390);
 for(int i=0;i<5;i++){owned[i]=fork();check(owned[i]>=0);if(!owned[i]){if(i==1)drop();char *const a[]={i==4?DIR "/arxnonmatch":DIR "/relayd",i==3?"exit":"hold",NULL};execve(a[0],a,env);_exit(1);}}
 for(int retry=0;;retry++){int ready=0;for(int i=0;i<5;i++){struct kinfo_proc p;size_t n=sizeof(p);int m[]={CTL_KERN,KERN_PROC,KERN_PROC_PID,owned[i],sizeof(p),1};check(!sysctl(m,6,&p,&n,NULL,0));ready+=n==sizeof(p)&&!strcmp(p.p_comm,i==4?"arxnonmatch":"relayd")&&(i!=3||(p.p_stat==SDEAD&&(p.p_psflags&PS_ZOMBIE)));}if(ready==5)break;check(retry<100);usleep(20000);}
 check(!kill(owned[2],SIGSTOP));int status;check(waitpid(owned[2],&status,WUNTRACED)==owned[2]&&WIFSTOPPED(status));
 checker=fork();check(checker>=0);if(!checker){char *const a[]={DIR "/arxwall-service-check","--disposable","--core","/home/arxwall-startup/arxwall-core","--control","/home/arxwall-startup/arxwallctl",NULL};execve(a[0],a,env);_exit(1);}
 pid_t waited;do{waited=waitpid(checker,&status,0);}while(waited<0&&errno==EINTR);check(waited==checker&&!interrupted&&WIFEXITED(status)&&WEXITSTATUS(status)==0);checker=0;cleanup();memset(owned,0,sizeof(owned));alarm(0);size=sizeof(records);check(!sysctl(mib,6,records,&size,NULL,0)&&size&&size<sizeof(records));for(size_t i=0;i<size/sizeof(records[0]);i++)check(strcmp(records[i].p_comm,"relayd")&&strcmp(records[i].p_comm,"arxnonmatch"));return 0;
}
