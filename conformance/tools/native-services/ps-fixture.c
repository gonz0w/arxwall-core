/* SPDX-License-Identifier: BSD-3-Clause
 * Fixed private-jail failures. Never installed over the guest's /bin/ps.
 */
#include <sys/wait.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void native(void) {
 char *const args[]={"/bin/ps.real","-A","-o","state=,ucomm=",NULL};
 char *const env[]={"PATH=/bin:/usr/bin:/sbin:/usr/sbin","LANG=C","LC_ALL=C",NULL};
 execve(args[0],args,env);_exit(75);
}
static int emit(int fd,const char *data,size_t length) {
 while(length){ssize_t n=write(fd,data,length);if(n<0&&errno==EINTR)continue;if(n<=0)return 76;data+=n;length-=(size_t)n;}return 0;
}
int main(int argc,char **argv) {
 if(argc!=4||strcmp(argv[1],"-A")||strcmp(argv[2],"-o")||strcmp(argv[3],"state=,ucomm="))return 71;
 char mode[32]={0};FILE *f=fopen("/fixture-mode","r");if(!f)return 72;if(!fgets(mode,sizeof(mode),f)){fclose(f);return 73;}fclose(f);
 if(!strcmp(mode,"timeout\n")){for(;;)pause();}
 if(!strcmp(mode,"malformed\n"))return emit(1,"S relayd\n? relayd\n",18);
 if(!strcmp(mode,"truncated\n"))return emit(1,"S relayd\nS relayd",17);
 if(!strcmp(mode,"stdout-limit\n")||!strcmp(mode,"stderr-limit\n")){
  char block[4096];memset(block,'x',sizeof(block));int fd=!strcmp(mode,"stdout-limit\n")?1:2;
  for(int i=0;i<1025;i++){int rc=emit(fd,block,sizeof(block));if(rc)return rc;}return 0;
 }
 if(!strcmp(mode,"record-limit\n")){for(int i=0;i<16385;i++){int rc=emit(1,"S relayd\n",9);if(rc)return rc;}return 0;}
 if(!strcmp(mode,"line-limit\n")){char line[4098];memset(line,'x',sizeof(line));line[0]='S';line[1]=' ';line[4097]='\n';return emit(1,line,sizeof(line));}
 if(!strcmp(mode,"failed-exit\n")){
  pid_t child=fork();if(child<0)return 77;if(!child)native();int status;pid_t result;
  do{result=waitpid(child,&status,0);}while(result<0&&errno==EINTR);
  if(result!=child||!WIFEXITED(status)||WEXITSTATUS(status)!=0)return 78;
  return 71;
 }
 if(strcmp(mode,"native\n"))return 74;
 native();
}
