/* SPDX-License-Identifier: BSD-3-Clause */
#include "compiler.h"
#ifdef ARX_COMMISSION_SEALED
#include "commission-owned.h"
#endif
#ifdef ARX_RUNTIME_SEALED
#include "runtime-seal.h"
#endif
#include <stdint.h>
#include <string.h>
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_COMPILER_TEST)
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#define PROGRAM "/usr/local/libexec/arxwall-policy-compiler"
enum { PROGRAM_FD, PARENT_FD, CHILD_FD, NULL_FD, FDS };
enum { NEW, RUNNING, DATA, FAILED, UNKNOWN };
struct arx_guardian_compiler_attempt {
    size_t request_size, written, output_size, expected;
    int fd[FDS], original_fd[FDS], close_attempted[FDS], close_result[FDS], close_error[FDS];
    int attempted, phase, failed, uncertain, input_end_attempted, input_ended, eof;
    int reaped, zero, term_attempted, kill_attempted, released;
    int wait_status, wait_error;
    pid_t child; /* Assigned ONLY by actual successful fork. Never imported. */
    pid_t fork_result, wait_observed;
    uid_t uid;
    gid_t gid;
    uint64_t started, last, stop_at;
};
static struct arx_guardian_compiler_attempt jobs[ARX_GUARDIAN_COMPILER_JOBS_MAX], legacy;
static size_t jobs_used;
static struct arx_guardian_compiler_attempt *active, *legacy_owner;
static int legacy_attempted;
static struct {
    unsigned char request[ARX_GUARDIAN_COMPILER_REQUEST_MAX];
    unsigned char output[ARX_GUARDIAN_COMPILER_OUTPUT_MAX + 1U];
} workspace;
_Static_assert(sizeof(legacy) <= 256U, "compiler retained attempt metadata");
_Static_assert(sizeof(jobs)+sizeof(legacy)+sizeof(workspace) < 5U*1024U*1024U,
    "compiler shared workspace and engineering attempt ceiling");
#define c (*active)

/* Equality against already issued identities precedes every dereference. A
 * pointer-shaped value, index or PID can never register a caller-owned object. */
static struct arx_guardian_compiler_attempt *registered(const struct arx_guardian_compiler_attempt *p)
{
    if(p==NULL) return NULL;
    if(legacy_owner!=NULL && p==legacy_owner) return legacy_owner;
    for(size_t i=0;i<jobs_used;i++) if(p==&jobs[i]) return &jobs[i];
    return NULL;
}
static int selected(const struct arx_guardian_compiler_attempt *p)
{ struct arx_guardian_compiler_attempt *owned=registered(p);return owned!=NULL && owned==active && !owned->released; }
static void reserve(struct arx_guardian_compiler_attempt *p)
{
    /* This is virgin static storage, never a recycled old attempt. */
    for(int i=0;i<FDS;i++) p->fd[i]=p->original_fd[i]=-1;
    active=p;
}

static uint32_t number(const unsigned char *p)
{ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static size_t frame(const unsigned char *p, size_t have, int output)
{
    static const uint32_t cap[4] = {256U*1024U,64U*1024U,1024U*1024U,2048U*1024U};
    int observed=!output && have>=8 && !memcmp(p,"ARXCQ02\n",8);
    size_t total = output ? 24U : observed ? 20U : 16U;
    unsigned n = output ? 4U : observed ? 3U : 2U;
    if(have < total || memcmp(p,output ? "ARXCB01\n" : observed ? "ARXCQ02\n" : "ARXCQ01\n",8)) return 0;
    for(unsigned i=0;i<n;i++) { uint32_t value=number(p+8+4*i),limit=observed&&i==2?64U*1024U:cap[i];if(!value || value>limit) return 0; total+=value; }
    return total;
}
static int clock_now(uint64_t *value)
{
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || t.tv_nsec<0 || t.tv_nsec>=1000000000L ||
        (uint64_t)t.tv_sec>(UINT64_MAX-999)/1000) return -1;
    *value=(uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
    return 0;
}
static int close_slot(int slot)
{
    if(c.fd[slot]<0) return 0;
    if(c.close_attempted[slot]) return -1;
    c.close_attempted[slot]=1;
    c.close_result[slot]=close(c.fd[slot]);
    if(c.close_result[slot]) { c.close_error[slot]=errno;c.uncertain=1;return -1; }
    c.fd[slot]=-1;return 0;
}
static int close_all(void)
{
    int bad=0;
    for(int i=0;i<FDS;i++) if(c.fd[i]>=0 && !c.close_attempted[i] && close_slot(i)) bad=1;
    for(int i=0;i<FDS;i++) if(c.fd[i]>=0) bad=1;
    return bad ? -1 : 0;
}
static int adopt(int slot,int fd)
{
    if(fd<0) return -1;
    c.original_fd[slot]=fd;
    for(int i=0;i<FDS;i++) if(c.fd[i]==fd) { c.uncertain=1;return -1; }
    c.fd[slot]=fd;
    return fd>=3 ? 0 : -1;
}
static int nochild(void)
{
    c.failed=1;
    (void)close_all();
    c.phase=c.uncertain ? UNKNOWN : FAILED;
    return -1;
}
static void fail_at(uint64_t now)
{ if(!c.failed) { c.failed=1;c.stop_at=now; } }
static int uncertain(void)
{ c.failed=1;c.uncertain=1;c.phase=UNKNOWN;return -1; }
static int m1_id(unsigned long value)
{ return value>=32764UL && value<=32767UL; }
static int principal(void)
{
    struct passwd *p=getpwnam("_arxcmp");
    struct group *g;
    if(p==NULL || p->pw_name==NULL || strcmp(p->pw_name,"_arxcmp") || !p->pw_uid || !p->pw_gid ||
        p->pw_uid==(uid_t)-1 || p->pw_gid==(gid_t)-1 || m1_id(p->pw_uid) || m1_id(p->pw_gid) ||
        p->pw_dir==NULL || strcmp(p->pw_dir,"/var/empty") ||
        p->pw_shell==NULL || strcmp(p->pw_shell,"/sbin/nologin")) return -1;
    c.uid=p->pw_uid;c.gid=p->pw_gid;
    p=getpwuid(c.uid);
    if(p==NULL || p->pw_name==NULL || strcmp(p->pw_name,"_arxcmp") || p->pw_uid!=c.uid || p->pw_gid!=c.gid) return -1;
    g=getgrnam("_arxcmp");
    if(g==NULL || g->gr_name==NULL || strcmp(g->gr_name,"_arxcmp") || g->gr_gid!=c.gid ||
        g->gr_mem==NULL || g->gr_mem[0]!=NULL) return -1;
    g=getgrgid(c.gid);
    return g==NULL || g->gr_name==NULL || strcmp(g->gr_name,"_arxcmp") || g->gr_gid!=c.gid ? -1 : 0;
}
static int program_same(void)
{
    static const char *const dirs[]={"/","/usr","/usr/local","/usr/local/libexec"};
    struct stat a,b;
    for(unsigned i=0;i<sizeof(dirs)/sizeof(dirs[0]);i++) {
        if(lstat(dirs[i],&a) || !S_ISDIR(a.st_mode) || a.st_uid || a.st_gid || (a.st_mode&07777)!=0755) return -1;
    }
    if(lstat(PROGRAM,&a) || fstat(c.fd[PROGRAM_FD],&b) || !S_ISREG(a.st_mode) || !S_ISREG(b.st_mode) ||
        a.st_uid || a.st_gid || b.st_uid || b.st_gid || (a.st_mode&07777)!=0555 || (b.st_mode&07777)!=0555 ||
        a.st_nlink!=1 || b.st_nlink!=1 || a.st_size<1 || a.st_size>64*1024*1024 ||
        a.st_size!=b.st_size || a.st_dev!=b.st_dev || a.st_ino!=b.st_ino) return -1;
    /* Same observations do not pin pathname exec or its loader/libraries.
     * Continuous supported-writer exclusion and native custody remain gates. */
#ifdef ARX_COMMISSION_SEALED
    return arx_guardian_commission_compiler_image(c.fd[PROGRAM_FD]);
#elif defined(ARX_RUNTIME_SEALED)
    return arx_guardian_runtime_material(ARX_SEAL_COMPILER, c.fd[PROGRAM_FD]);
#else
    return 0;
#endif
}
static void child(void)
{
    struct sigaction action;
    sigset_t mask;
    struct stat empty;
    struct rlimit cpu={5,5}, data={512U*1024U*1024U,512U*1024U*1024U};
    struct rlimit files={32,32}, core={0,0}, file_size={0,0}, processes={16,16};
    uid_t u[3];gid_t g[3];
    int flags;
    char *argv[]={PROGRAM,NULL};
    char *env[]={"LANG=C","LC_ALL=C","TZ=UTC","GOMAXPROCS=2","GOMEMLIMIT=134217728",NULL};
    memset(&action,0,sizeof(action));action.sa_handler=SIG_DFL;
    if(sigemptyset(&action.sa_mask) || sigemptyset(&mask) || sigprocmask(SIG_SETMASK,&mask,NULL) ||
        sigaction(SIGINT,&action,NULL) || sigaction(SIGTERM,&action,NULL) ||
        sigaction(SIGCHLD,&action,NULL) || sigaction(SIGPIPE,&action,NULL) || program_same() ||
        setrlimit(RLIMIT_CPU,&cpu) || setrlimit(RLIMIT_DATA,&data) || setrlimit(RLIMIT_NOFILE,&files) ||
        setrlimit(RLIMIT_CORE,&core) || setrlimit(RLIMIT_FSIZE,&file_size) || setrlimit(RLIMIT_NPROC,&processes)) _exit(78);
    /* Parent remains nonblocking; the child's distinct endpoint becomes blocking
     * stdin/stdout. Both directions are pumped concurrently by the parent. */
    flags=fcntl(c.fd[CHILD_FD],F_GETFL);
    if(flags<0 || fcntl(c.fd[CHILD_FD],F_SETFL,flags&~O_NONBLOCK) ||
        dup2(c.fd[CHILD_FD],0)!=0 || dup2(c.fd[CHILD_FD],1)!=1 || dup2(c.fd[NULL_FD],2)!=2 ||
        closefrom(3) || lstat("/var",&empty) || !S_ISDIR(empty.st_mode) || empty.st_uid || empty.st_gid ||
        (empty.st_mode&07777)!=0755 || lstat("/var/empty",&empty) || !S_ISDIR(empty.st_mode) || empty.st_uid || empty.st_gid ||
        (empty.st_mode&07777)!=0755 || chdir("/var/empty")) _exit(78);
    (void)umask(077);
    if(setgroups(0,NULL) || setresgid(c.gid,c.gid,c.gid) || setresuid(c.uid,c.uid,c.uid) ||
        getgroups(0,NULL)!=0 || getresgid(&g[0],&g[1],&g[2]) || getresuid(&u[0],&u[1],&u[2]) ||
        g[0]!=c.gid || g[1]!=c.gid || g[2]!=c.gid || u[0]!=c.uid || u[1]!=c.uid || u[2]!=c.uid ||
        unveil(PROGRAM,"x") || unveil("/usr/libexec/ld.so","rx") || unveil("/usr/lib","r") ||
        unveil("/var/empty","r") || unveil(NULL,NULL) ||
        pledge("stdio rpath prot_exec exec","stdio rpath prot_exec")) _exit(78);
    /* This source promise set is not qualified Go/loader/syscall/resource fit.
     * No proc/exec/id/inet/sendfd survives exec; no resident root Go service. */
    execve(PROGRAM,argv,env);
    _exit(78);
}
static int begin_current(const unsigned char *request,size_t count)
{
    struct utsname host;
    struct sigaction disposition;
    struct stat null_name,null_opened;
    int pair[2]={-1,-1}, fd, parent_bad, child_bad;
    c.attempted=1;c.phase=FAILED;
    if(request==NULL || count<16 || count>sizeof(workspace.request) ||
        frame(request,count,0)!=count) { c.failed=1;return -1; }
    memcpy(workspace.request,request,count);c.request_size=count;
    if(getuid() || geteuid() || getgid() || getegid() || uname(&host) || strcmp(host.sysname,"OpenBSD") ||
        strcmp(host.release,"8.0") || strcmp(host.machine,"amd64") || principal() ||
        clock_now(&c.started) || c.started>UINT64_MAX-12000 ||
        sigaction(SIGCHLD,NULL,&disposition) || disposition.sa_handler!=SIG_DFL || (disposition.sa_flags&SA_NOCLDWAIT)) return nochild();
    c.last=c.started;
    fd=open(PROGRAM,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(adopt(PROGRAM_FD,fd) || program_same()) return nochild();
    if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)) {
        if(pair[0]!=-1 || pair[1]!=-1) c.uncertain=1;
        return nochild();
    }
    parent_bad=adopt(PARENT_FD,pair[0]);child_bad=adopt(CHILD_FD,pair[1]);
    if(parent_bad || child_bad) return nochild();
    fd=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    if(adopt(NULL_FD,fd) || lstat("/dev/null",&null_name) || fstat(c.fd[NULL_FD],&null_opened) ||
        !S_ISCHR(null_name.st_mode) || !S_ISCHR(null_opened.st_mode) || null_name.st_uid || null_name.st_gid ||
        null_opened.st_uid || null_opened.st_gid || null_name.st_rdev!=null_opened.st_rdev) return nochild();
    c.fork_result=fork();c.child=c.fork_result;
    if(c.child<0) { c.child=0;return nochild(); }
    if(c.child==0) child();
    if(c.child<=1) return uncertain();
    c.phase=RUNNING;
    if(close_slot(CHILD_FD) || close_slot(NULL_FD)) { fail_at(c.last);c.uncertain=1; }
    return 0;
}
static int io_once(uint64_t now)
{
    struct pollfd p={c.fd[PARENT_FD],POLLIN,0};
    ssize_t n;size_t want;
    if(c.written<c.request_size) p.events|=POLLOUT;
    if(poll(&p,1,0)<0) return -1;
    if(p.revents&POLLNVAL) return -1;
    if((p.revents&POLLOUT) && c.written<c.request_size) {
        want=c.request_size-c.written;if(want>4096) want=4096;
        n=send(p.fd,workspace.request+c.written,want,MSG_NOSIGNAL);
        if(n<0) { if(n!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) return -1; }
        else if(n==0 || (size_t)n>want) return -1;
        else c.written+=(size_t)n;
    }
    if(c.written==c.request_size && !c.input_end_attempted) {
        c.input_end_attempted=1;
        if(shutdown(p.fd,SHUT_WR)) return -1;
        c.input_ended=1;
    }
    if((p.revents&(POLLIN|POLLHUP|POLLERR)) && !c.eof) {
        want=sizeof(workspace.output)-c.output_size;if(want>4096) want=4096;
        if(!want) return -1;
        n=recv(p.fd,workspace.output+c.output_size,want,0);
        if(n<0) { if(n!=-1 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) return -1; }
        else if((size_t)n>want) return -1;
        else if(n==0) c.eof=1;
        else c.output_size+=(size_t)n;
        if(c.output_size>=24 && !c.expected) { c.expected=frame(workspace.output,c.output_size,1);if(!c.expected) return -1; }
        if(c.expected && c.output_size>c.expected) return -1;
        if(c.eof && (!c.input_ended || !c.expected || c.output_size!=c.expected)) return -1;
    }
    (void)now;return 0;
}
static int step_current(void)
{
    uint64_t now;int status;pid_t observed;
    if(c.phase==DATA) return 1;
    if(c.phase!=RUNNING) return -1;
    if(clock_now(&now) || now<c.last) return uncertain();
    c.last=now;
    if(now-c.started>=10000) fail_at(now);
    if(!c.failed && io_once(now)) fail_at(now);
    /* Keep the healthy original unreaped until its complete frame AND EOF.
     * Failed paths may reap earlier but can never expose output. */
    if(!c.failed && !c.eof) return 0;
    if(!c.reaped) {
        observed=waitpid(c.child,&status,WNOHANG);c.wait_observed=observed;
        if(observed<0) c.wait_error=errno;
        if(observed<0 || (observed>0 && observed!=c.child)) return uncertain();
        if(observed==c.child) {
            c.wait_status=status;
            /* Exact PID alone may be a traced stop under WNOHANG. Retain the
             * original attempt/FD history without publishing or retiring it. */
            if(!WIFEXITED(status) && !WIFSIGNALED(status)) return uncertain();
            c.reaped=1;c.zero=WIFEXITED(status)&&WEXITSTATUS(status)==0;if(!c.zero) fail_at(now);
        }
    }
    if(c.failed && !c.reaped) {
        if(!c.term_attempted) { c.term_attempted=1;if(kill(c.child,SIGTERM)) return uncertain(); }
        else if(now-c.stop_at>=1000 && !c.kill_attempted) { c.kill_attempted=1;if(kill(c.child,SIGKILL)) return uncertain(); }
        if(now-c.stop_at>=2000) return uncertain();
        return 0;
    }
    if(c.reaped && (c.failed || c.eof)) {
        if(close_all()) return uncertain();
        if(clock_now(&now) || now<c.last) return uncertain();
        c.last=now;
        if(now-c.started>=10000) c.failed=1;
        if(c.failed || c.uncertain || !c.zero || !c.input_ended || !c.eof || c.output_size!=c.expected) { c.phase=c.uncertain ? UNKNOWN : FAILED;return -1; }
        c.phase=DATA;return 1;
    }
    return 0;
}
int arx_guardian_compiler_attempt_begin(const unsigned char *request,size_t count,
    const struct arx_guardian_compiler_attempt **out)
{
    if(out!=NULL) *out=NULL;
    if(out==NULL || active!=NULL || jobs_used==ARX_GUARDIAN_COMPILER_JOBS_MAX ||
        arx_guardian_compiler_admission()) return -1;
    reserve(&jobs[jobs_used++]);*out=active;
    return begin_current(request,count);
}
int arx_guardian_compiler_attempt_step(const struct arx_guardian_compiler_attempt *p)
{ return selected(p) ? step_current() : -1; }
const unsigned char *arx_guardian_compiler_attempt_output(
    const struct arx_guardian_compiler_attempt *p,size_t *count)
{
    if(count!=NULL) *count=0;
    if(count==NULL || !selected(p) || c.phase!=DATA) return NULL;
    *count=c.output_size;return workspace.output;
}
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *p)
{ return selected(p) && c.phase==DATA ? 0 : -1; }
int arx_guardian_compiler_attempt_release(const struct arx_guardian_compiler_attempt *p)
{
    if(!selected(p) || (c.phase!=DATA && c.phase!=FAILED) || c.uncertain ||
        (c.child!=0 && !c.reaped)) return -1;
    for(int i=0;i<FDS;i++) if(c.fd[i]>=0) return -1;
    /* Only availability/buffers change; original PID/wait/FD/close history is
     * retained. The distinct next attempt can never mutate this context. */
    memset(workspace.output,0,c.output_size);memset(workspace.request,0,c.request_size);
    c.released=1;active=NULL;
    return 0;
}
int arx_guardian_compiler_begin(const unsigned char *request,size_t count)
{
    if(legacy_attempted) return -1;
    legacy_attempted=1;
    if(active!=NULL || arx_guardian_compiler_admission()) return -1;
    reserve(&legacy);legacy_owner=active;
    return begin_current(request,count);
}
int arx_guardian_compiler_step(void)
{ return arx_guardian_compiler_attempt_step(legacy_owner); }
const unsigned char *arx_guardian_compiler_output(size_t *count)
{ return arx_guardian_compiler_attempt_output(legacy_owner,count); }
int arx_guardian_compiler_current(void)
{ return arx_guardian_compiler_attempt_current(legacy_owner); }
int arx_guardian_compiler_release(void)
{ return selected(legacy_owner) && c.phase==DATA ? arx_guardian_compiler_attempt_release(legacy_owner) : -1; }
#undef c

#else
/* No host subprocess/filesystem emulation or positive source gate. */
int arx_guardian_compiler_attempt_begin(const unsigned char *p,size_t n,
    const struct arx_guardian_compiler_attempt **out)
{ (void)p;(void)n;if(out) *out=NULL;return -1; }
int arx_guardian_compiler_attempt_step(const struct arx_guardian_compiler_attempt *p)
{ (void)p;return -1; }
const unsigned char *arx_guardian_compiler_attempt_output(const struct arx_guardian_compiler_attempt *p,size_t *n)
{ (void)p;if(n) *n=0;return NULL; }
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *p)
{ (void)p;return -1; }
int arx_guardian_compiler_attempt_release(const struct arx_guardian_compiler_attempt *p)
{ (void)p;return -1; }
static int attempted;
int arx_guardian_compiler_begin(const unsigned char *p,size_t n)
{ (void)p;(void)n;if(!attempted) { attempted=1;(void)arx_guardian_compiler_admission(); }return -1; }
int arx_guardian_compiler_step(void) { return -1; }
const unsigned char *arx_guardian_compiler_output(size_t *n) { if(n) *n=0;return NULL; }
int arx_guardian_compiler_current(void) { return -1; }
int arx_guardian_compiler_release(void) { return -1; }
#endif
