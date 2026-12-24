/* SPDX-License-Identifier: BSD-3-Clause */
#include "lan-platform.h"
#include "preapply.h"
#include "install.h"
#ifdef ARX_RUNTIME_SEALED
#include "runtime-seal.h"
#endif
#include <errno.h>
#include <string.h>
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_LAN_PLATFORM_TEST)
#ifndef ARX_LAN_PLATFORM_TEST
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/tcp_fsm.h>
#include <net/pfvar.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <pwd.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#endif
#define PROGRAM "/usr/local/libexec/arxwall-lan-verifier"
#define CREDENTIAL_DIRECTORY "/etc/arxwall/confirmation"
#define CERT CREDENTIAL_DIRECTORY "/confirmation.crt"
#define KEY CREDENTIAL_DIRECTORY "/confirmation.key"
static int supported(void)
{
    struct utsname h;
#ifndef ARX_LAN_PLATFORM_TEST
    if(arx_guardian_lan_platform_admission()) return 0;
#endif
    return !getuid() && !geteuid() && !getgid() && !getegid() && !uname(&h) &&
        !strcmp(h.sysname,"OpenBSD") && !strcmp(h.release,"8.0") && !strcmp(h.machine,"amd64");
}
static size_t width(unsigned family) { return family==4 ? 4U : family==6 ? 16U : 0U; }
static int literal(const char *s,size_t n)
{ const char *end=memchr(s,0,n);return end && end!=s; }
static int address_ok(unsigned family,const unsigned char *p)
{
    static const unsigned char zero[16]={0}, loop[16]={0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if(family==4) return p[0]!=0 && p[0]!=127 && p[0]<224 && memcmp(p,"\xff\xff\xff\xff",4);
    if(family!=6 || !memcmp(p,zero,16) || !memcmp(p,loop,16) || p[0]==255 ||
        (p[0]==254 && (p[1]&192)==128) || (!memcmp(p,zero,10) && p[10]==255 && p[11]==255)) return 0;
    return 1;
}
static int profile_ok(const struct arx_guardian_lan_profile *p)
{
    static const unsigned char zero[12]={0};
    if(!p || !width(p->family) || !p->port || !p->ifindex || !literal(p->interface,16) ||
        !strcmp(p->interface,"lo0") || !address_ok(p->family,p->address) ||
        (p->family==4 && memcmp(p->address+4,zero,12)) || !p->rule_count || p->rule_count>4096 ||
        !p->management_count || p->management_count>4096) return -1;
    for(uint32_t i=0;i<p->management_count;i++)
        if(p->management_rules[i]>=p->rule_count || (i && p->management_rules[i]<=p->management_rules[i-1])) return -1;
    return 0;
}
/* Temporary cursor is retained even if its once-only XEND is uncertain. No
 * reset/retry/adoption path; the root lifetime must then remain failed closed. */
static struct map_scan { int attempted,fd,open,end_attempted;uint32_t ticket;const void *owner; } legacy_scan,review_scans[4096],candidate_scans[4096];
static unsigned reviews_used,candidates_used;
static int original(int fd,uint32_t ticket)
{
    struct pfioc_rule r;
    memset(&r,0,sizeof(r));r.ticket=ticket;
    /* Original cursor MUST already be at EOF. nr is not a seek operation. */
    if(ioctl(fd,DIOCGETRULE,&r)!=-1 || errno!=ENOENT) return -1;
    return 0;
}
static int management_label(const char *s,unsigned expected)
{
    char label[64];unsigned n=0;char digits[10];size_t used=15;
    memcpy(label,"arx_management_",15); /* includes no terminator: prefix is15 */
    do { digits[n++]=(char)('0'+expected%10);expected/=10; } while(expected);
    for(unsigned i=0;i<n;i++) label[used++]=digits[n-i-1];
    label[used]=0;return !strcmp(s,label);
}
static int interface_check(const struct arx_guardian_lan_profile *p,const unsigned char *peer)
{
    struct ifaddrs *head=NULL,*i;unsigned count=0,found=0;int bad=0;
    if(getifaddrs(&head)) return -1;
    for(i=head;i;i=i->ifa_next) {
        const unsigned char *a;unsigned f;
        if(++count>4096 || !i->ifa_name) { bad=1;break; }
        if(!i->ifa_addr) continue;
        if(i->ifa_addr->sa_family==AF_INET) { f=4;a=(const unsigned char *)&((struct sockaddr_in *)i->ifa_addr)->sin_addr; }
        else if(i->ifa_addr->sa_family==AF_INET6) { f=6;a=(const unsigned char *)&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr; }
        else continue;
        if(f!=p->family) continue;
        if(peer && !memcmp(a,peer,width(f))) { bad=1;break; } /* ALL gateway-local addresses */
        if(!memcmp(a,p->address,width(f))) {
            if(strcmp(i->ifa_name,p->interface) || !(i->ifa_flags&IFF_UP) ||
                (i->ifa_flags&IFF_LOOPBACK) || ++found!=1) { bad=1;break; }
        }
    }
    freeifaddrs(head);
    return bad || found!=1 || if_nametoindex(p->interface)!=p->ifindex ? -1 : 0;
}
static int plan_scan(struct map_scan *scan,int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{
    struct arx_guardian_lan_profile p;struct pfioc_rule r;uint32_t fresh;int bad=0,ended;
    if(scan->attempted) return -1;
    scan->attempted=1;
    if(!supported() || fd<3 || !ticket || !count || count>4096 || !labels || !out || original(fd,ticket)) return -1;
    memset(&p,0,sizeof(p));p.rule_count=count;
    memset(&r,0,sizeof(r));
    if(ioctl(fd,DIOCGETRULES,&r)) return -1;
    fresh=r.ticket;scan->fd=fd;scan->ticket=fresh;scan->open=1;
    if(!fresh || fresh==ticket || r.nr!=count) bad=1;
    for(uint32_t i=0;!bad && i<count;i++) {
        memset(&r,0,sizeof(r));r.ticket=fresh;
        if(ioctl(fd,DIOCGETRULE,&r) || r.nr!=i || r.rule.nr!=i || r.anchor[0] || r.anchor_call[0] ||
            !memchr(r.rule.label,0,64) || memcmp(r.rule.label,labels[i],64)) { bad=1;break; }
        if(strncmp(r.rule.label,"arx_management_",15)) continue;
        struct pf_rule *q=&r.rule;unsigned f=q->af==AF_INET ? 4 : q->af==AF_INET6 ? 6 : 0;
        size_t bytes=width(f);static const unsigned char full[16]={255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255};
        if(!management_label(q->label,p.management_count) || !bytes || q->action!=PF_PASS || q->direction!=PF_IN ||
            !q->quick || q->ifnot || !literal(q->ifname,16) || q->rcv_ifname[0] || q->proto!=IPPROTO_TCP ||
            q->keep_state!=PF_STATE_NORMAL || q->rule_flag!=PFRULE_IFBOUND || q->src.neg || q->dst.neg ||
            q->src.addr.type!=PF_ADDR_ADDRMASK || q->dst.addr.type!=PF_ADDR_ADDRMASK || q->src.port_op!=PF_OP_NONE ||
            q->dst.port_op!=PF_OP_EQ || !q->dst.port[0] || q->dst.port[1] ||
            memcmp(q->dst.addr.v.a.mask.addr8,full,bytes) || q->nat.addr.type!=PF_ADDR_NONE ||
            q->rdr.addr.type!=PF_ADDR_NONE || q->route.addr.type!=PF_ADDR_NONE || q->rt || q->naf ||
            q->onrdomain!=-1 || q->rtableid!=-1 || q->flags!=TH_SYN || q->flagset!=(TH_SYN|TH_ACK)) { bad=1;break; }
        if(!p.management_count) {
            p.family=f;memcpy(p.address,q->dst.addr.v.a.addr.addr8,bytes);p.port=ntohs(q->dst.port[0]);
            memcpy(p.interface,q->ifname,16);p.ifindex=if_nametoindex(p.interface);
        } else if(p.family!=f || memcmp(p.address,q->dst.addr.v.a.addr.addr8,bytes) ||
            p.port!=ntohs(q->dst.port[0]) || strcmp(p.interface,q->ifname)) { bad=1;break; }
        p.management_rules[p.management_count++]=i;
    }
    if(!bad) { memset(&r,0,sizeof(r));r.ticket=fresh;if(ioctl(fd,DIOCGETRULE,&r)!=-1 || errno!=ENOENT) bad=1; }
    /* Exactly one transaction-end attempt even after a failed scan; no retry. */
    scan->end_attempted=1;ended=ioctl(fd,DIOCXEND,&fresh);
    if(!ended) scan->open=0;
    if(bad || ended || original(fd,ticket) || profile_ok(&p) || interface_check(&p,NULL)) return -1;
    *out=p;return 0;
}
int arx_guardian_lan_plan(int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{ return plan_scan(&legacy_scan,fd,ticket,count,labels,out); }
static struct map_scan *reserve_scan(struct map_scan *a,unsigned *used,const void *owner)
{
 if(!owner || *used>=4096 || legacy_scan.open)return NULL;
 for(unsigned i=0;i<reviews_used;i++)if(review_scans[i].open)return NULL;
 for(unsigned i=0;i<candidates_used;i++)if(candidate_scans[i].open)return NULL;
 for(unsigned i=0;i<*used;i++)if(a[i].owner==owner)return NULL;
 a[*used].owner=owner;return &a[(*used)++];
}
int arx_guardian_lan_plan_review(const struct arx_guardian_apply_plan *owner,int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{
 struct map_scan *scan;
 if(!owner)return -1;
#ifndef ARX_LAN_PLATFORM_TEST
 if(arx_guardian_lan_platform_admission())return -1;
#endif
 scan=reserve_scan(review_scans,&reviews_used,owner);
 if(!scan || arx_guardian_apply_plan_current(owner))return -1;
 return plan_scan(scan,fd,ticket,count,labels,out);
}
int arx_guardian_lan_plan_candidate(struct arx_guardian_activation *owner,int fd,uint32_t ticket,uint32_t count,const unsigned char (*labels)[64],struct arx_guardian_lan_profile *out)
{
 struct map_scan *scan;
 if(!owner)return -1;
#ifndef ARX_LAN_PLATFORM_TEST
 if(arx_guardian_lan_platform_admission())return -1;
#endif
 scan=reserve_scan(candidate_scans,&candidates_used,owner);
 if(!scan || arx_guardian_activation_current(owner))return -1;
 return plan_scan(scan,fd,ticket,count,labels,out);
}
static int socket_address(int fd,int peer,unsigned *family,unsigned char *addr,uint16_t *port)
{
    struct sockaddr_storage s;socklen_t n=sizeof(s);int result;
    memset(&s,0,sizeof(s));result=peer ? getpeername(fd,(struct sockaddr *)&s,&n) : getsockname(fd,(struct sockaddr *)&s,&n);
    memset(addr,0,16);
    if(result) return -1;
    if(s.ss_family==AF_INET && n==sizeof(struct sockaddr_in)) {
        struct sockaddr_in *a=(struct sockaddr_in *)&s;*family=4;memcpy(addr,&a->sin_addr,4);*port=a->sin_port;
    } else if(s.ss_family==AF_INET6 && n==sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *a=(struct sockaddr_in6 *)&s;
        if(a->sin6_scope_id || a->sin6_flowinfo) return -1;
        *family=6;memcpy(addr,&a->sin6_addr,16);*port=a->sin6_port;
    } else return -1;
    return *port && address_ok(*family,addr) ? 0 : -1;
}
int arx_guardian_lan_ingress(int fd,uint32_t ticket,int accepted,const struct arx_guardian_lan_profile *p)
{
    static struct pfsync_state states[10001]; /* event-loop only, no concurrent callers */
    struct pfioc_states query;unsigned peer_family,local_family,matches=0;
    unsigned char peer[16],local[16];uint16_t peer_port,local_port;
    if(!supported() || fd<3 || accepted<3 || !ticket || profile_ok(p) || original(fd,ticket) ||
        socket_address(accepted,1,&peer_family,peer,&peer_port) || socket_address(accepted,0,&local_family,local,&local_port) ||
        peer_family!=p->family || local_family!=p->family || local_port!=htons(p->port) ||
        memcmp(local,p->address,16) || interface_check(p,peer)) return -1;
    memset(&query,0,sizeof(query));query.ps_len=sizeof(states);query.ps_states=states;
    if(ioctl(fd,DIOCGETSTATES,&query) || query.ps_len%sizeof(states[0]) ||
        query.ps_len>10000U*sizeof(states[0])) return -1; /* full sentinel is truncated/overcap */
    for(size_t i=0;i<query.ps_len/sizeof(states[0]);i++) {
        struct pfsync_state *s=&states[i];struct pfsync_state_key *w=&s->key[PF_SK_WIRE],*k=&s->key[PF_SK_STACK];
        size_t bytes=width(p->family);int member=0;
        if(s->af!=(p->family==4 ? AF_INET : AF_INET6) || s->proto!=IPPROTO_TCP ||
            w->af!=s->af || memcmp(w->addr[0].addr8,peer,bytes) || memcmp(w->addr[1].addr8,local,bytes) ||
            w->port[0]!=peer_port || w->port[1]!=local_port) continue;
        /* ANY second exact wire tuple, including unsupported state, refuses. */
        if(++matches!=1 || s->direction!=PF_IN || !memchr(s->ifname,0,16) || strcmp(s->ifname,p->interface) ||
            w->rdomain || k->rdomain || k->af!=w->af ||
            /* Stock PF_IN/default routing exports return-route WIRE=-1 and
             * destination STACK=0 in network order; no routing override. */
            ntohl((uint32_t)s->rtableid[PF_SK_WIRE])!=UINT32_MAX || ntohl((uint32_t)s->rtableid[PF_SK_STACK])!=0 ||
            memcmp(w->addr,k->addr,sizeof(w->addr)) || memcmp(w->port,k->port,sizeof(w->port)) || s->rt ||
            ntohl(s->anchor)!=UINT32_MAX || ntohl(s->nat_rule)!=UINT32_MAX ||
            (ntohs(s->state_flags)&PFSTATE_SLOPPY) || s->src.state!=TCPS_ESTABLISHED || s->dst.state!=TCPS_ESTABLISHED) return -1;
        for(uint32_t j=0;j<p->management_count;j++) if(ntohl(s->rule)==p->management_rules[j]) member=1;
        if(!member) return -1;
    }
    return matches==1 && !original(fd,ticket) ? 0 : -1;
}
int arx_guardian_lan_listener(const struct arx_guardian_lan_profile *p,int *out)
{
    struct sockaddr_storage s;int fd,yes=1;size_t n;
    if(!out) return -1;
    *out=-1;
    if(!supported() || profile_ok(p) || interface_check(p,NULL)) return -1;
    memset(&s,0,sizeof(s));
    if(p->family==4) { struct sockaddr_in *a=(struct sockaddr_in *)&s;a->sin_len=sizeof(*a);a->sin_family=AF_INET;a->sin_port=htons(p->port);memcpy(&a->sin_addr,p->address,4);n=sizeof(*a); }
    else { struct sockaddr_in6 *a=(struct sockaddr_in6 *)&s;a->sin6_len=sizeof(*a);a->sin6_family=AF_INET6;a->sin6_port=htons(p->port);memcpy(&a->sin6_addr,p->address,16);n=sizeof(*a); }
    fd=socket(p->family==4 ? AF_INET : AF_INET6,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,IPPROTO_TCP);
    /* Returned receipt remains root-owned even if setup fails. Listener setup
     * is split below so no hidden close/error can discard a descriptor. */
    *out=fd;
    if(fd<0) return -1;
    if(fd<3 || (p->family==6 && setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&yes,sizeof(yes))) ||
        bind(fd,(struct sockaddr *)&s,(socklen_t)n) || listen(fd,1)) return -1;
    return 0;
}
int arx_guardian_lan_accept(int fd)
{
    if(!supported() || fd<3) return -1;
    return accept4(fd,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
}
static int credential_same(int fd,const char *path,mode_t mode,off_t cap)
{
    struct stat a,b;int flags;
    if(lstat(path,&a) || fstat(fd,&b) || !S_ISREG(a.st_mode) || !S_ISREG(b.st_mode) ||
        a.st_uid || a.st_gid || b.st_uid || b.st_gid || (a.st_mode&07777)!=mode || (b.st_mode&07777)!=mode ||
        a.st_nlink!=1 || b.st_nlink!=1 || a.st_dev!=b.st_dev || a.st_ino!=b.st_ino || a.st_size!=b.st_size ||
        a.st_size<1 || a.st_size>cap || (flags=fcntl(fd,F_GETFL))<0 || (flags&O_ACCMODE)!=O_RDONLY) return -1;
#ifdef ARX_RUNTIME_SEALED
    return arx_guardian_runtime_material(mode==0444 ? ARX_SEAL_CERT : ARX_SEAL_KEY, fd);
#else
    return 0;
#endif
}
static int credential_directory_current(void)
{
    static const char *const parents[] = {"/", "/etc", "/etc/arxwall"};
    struct stat info;
    for (unsigned i = 0; i < sizeof(parents) / sizeof(parents[0]); i++) {
        if (lstat(parents[i], &info) || !S_ISDIR(info.st_mode) ||
            info.st_uid || info.st_gid || (info.st_mode & 07777) != 0755)
            return -1;
    }
    return lstat(CREDENTIAL_DIRECTORY, &info) || !S_ISDIR(info.st_mode) ||
        info.st_uid || info.st_gid || (info.st_mode & 07777) != 0700 ? -1 : 0;
}
int arx_guardian_lan_credentials(int *cert,int *key)
{
    if(!cert || !key || cert==key) return -1;
    *cert=*key=-1;
    if(!supported() || credential_directory_current()) return -1;
    *cert=open(CERT,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(*cert<3 || credential_same(*cert,CERT,0444,65536)) return -1;
    *key=open(KEY,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(*key<3 || *key==*cert || credential_same(*key,KEY,0400,16384)) return -1;
    return 0;
}
static int program_same(void)
{
    static const char *const dirs[]={"/","/usr","/usr/local","/usr/local/libexec"};struct stat a;
    for(unsigned i=0;i<4;i++) if(lstat(dirs[i],&a) || !S_ISDIR(a.st_mode) || a.st_uid || a.st_gid || (a.st_mode&07777)!=0755) return -1;
    if(lstat(PROGRAM,&a) || !S_ISREG(a.st_mode) || a.st_uid || a.st_gid || (a.st_mode&07777)!=0555 ||
        a.st_nlink!=1 || a.st_size<1 || a.st_size>64*1024*1024) return -1;
#ifdef ARX_RUNTIME_SEALED
    int fd=open(PROGRAM,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    struct stat b;
    if(fd<0) return -1;
    int bad=fstat(fd,&b)||b.st_dev!=a.st_dev||b.st_ino!=a.st_ino||
        arx_guardian_runtime_material(ARX_SEAL_VERIFIER,fd);
    return close(fd)||bad?-1:0;
#else
    return 0;
#endif
}
static int principal(uid_t *uid,gid_t *gid)
{
    struct passwd *p=getpwnam("_arxverify");struct group *g;
    if(!p || !p->pw_name || strcmp(p->pw_name,"_arxverify") || !p->pw_uid || !p->pw_gid || p->pw_uid==(uid_t)-1 ||
        p->pw_gid==(gid_t)-1 || (p->pw_uid>=32764 && p->pw_uid<=32767) || (p->pw_gid>=32764 && p->pw_gid<=32767) ||
        !p->pw_dir || strcmp(p->pw_dir,"/var/empty") || !p->pw_shell || strcmp(p->pw_shell,"/sbin/nologin")) return -1;
    *uid=p->pw_uid;*gid=p->pw_gid;p=getpwuid(*uid);
    if(!p || !p->pw_name || strcmp(p->pw_name,"_arxverify") || p->pw_uid!=*uid || p->pw_gid!=*gid) return -1;
    g=getgrnam("_arxverify");if(!g || !g->gr_name || strcmp(g->gr_name,"_arxverify") || g->gr_gid!=*gid || !g->gr_mem || g->gr_mem[0]) return -1;
    g=getgrgid(*gid);return !g || !g->gr_name || strcmp(g->gr_name,"_arxverify") || g->gr_gid!=*gid ? -1 : 0;
}
static void child(int control,int accepted,int cert,int key,uid_t uid,gid_t gid)
{
    int src[5]={control,accepted,cert,key,-1},stage[5],flags;struct stat a,b;
    struct rlimit cpu={5,5},data={512U*1024U*1024U,512U*1024U*1024U},files={32,32},core={0,0},size={0,0},processes={16,16};
    struct sigaction action;sigset_t mask;uid_t u[3];gid_t g[3];
    char *argv[]={PROGRAM,NULL};char *env[]={"LANG=C","LC_ALL=C","TZ=UTC","GOMAXPROCS=2","GOMEMLIMIT=134217728",NULL};
    memset(&action,0,sizeof(action));action.sa_handler=SIG_DFL;
    if(sigemptyset(&action.sa_mask) || sigemptyset(&mask) || sigprocmask(SIG_SETMASK,&mask,NULL) || sigaction(SIGINT,&action,NULL) ||
        sigaction(SIGTERM,&action,NULL) || sigaction(SIGCHLD,&action,NULL) || sigaction(SIGPIPE,&action,NULL) || program_same() ||
        credential_directory_current() || credential_same(cert,CERT,0444,65536) || credential_same(key,KEY,0400,16384) ||
        setrlimit(RLIMIT_CPU,&cpu) || setrlimit(RLIMIT_DATA,&data) ||
        setrlimit(RLIMIT_CORE,&core) || setrlimit(RLIMIT_FSIZE,&size) || setrlimit(RLIMIT_NPROC,&processes)) _exit(78);
    src[4]=open("/dev/null",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    if(src[4]<0 || lstat("/dev/null",&a) || fstat(src[4],&b) || !S_ISCHR(a.st_mode) || !S_ISCHR(b.st_mode) ||
        a.st_uid || a.st_gid || b.st_uid || b.st_gid || a.st_rdev!=b.st_rdev) _exit(78);
    for(unsigned i=0;i<5;i++) {
        for(unsigned j=0;j<i;j++) if(src[i]==src[j]) _exit(78);
        stage[i]=fcntl(src[i],F_DUPFD_CLOEXEC,7);if(stage[i]<7) _exit(78);
        for(unsigned j=0;j<i;j++) if(stage[i]==stage[j] || stage[i]==src[j]) _exit(78);
        for(unsigned j=0;j<5;j++) if(stage[i]==src[j]) _exit(78);
    }
    for(unsigned i=0;i<4;i++) if(dup2(stage[i],(int)i+3)!=(int)i+3) _exit(78);
    for(int i=0;i<3;i++) if(dup2(stage[4],i)!=i) _exit(78);
    for(int i=3;i<=6;i++) if((flags=fcntl(i,F_GETFD))<0 || (flags&FD_CLOEXEC)) _exit(78);
    /* The active guardian can already occupy 0..26. Staging /dev/null
     * and five duplicates needs room through fd 32. Apply the verifier's
     * cap after retiring inherited descriptors, before dropping privileges. */
    if(closefrom(7) || setrlimit(RLIMIT_NOFILE,&files)) _exit(78);
    if(lstat("/var",&a) || !S_ISDIR(a.st_mode) || a.st_uid || a.st_gid || (a.st_mode&07777)!=0755 ||
        lstat("/var/empty",&a) || !S_ISDIR(a.st_mode) || a.st_uid || a.st_gid || (a.st_mode&07777)!=0755 || chdir("/var/empty")) _exit(78);
    (void)umask(077);
    if(setgroups(0,NULL) || setresgid(gid,gid,gid) || setresuid(uid,uid,uid) || getgroups(0,NULL)!=0 ||
        getresgid(&g[0],&g[1],&g[2]) || getresuid(&u[0],&u[1],&u[2]) ||
        g[0]!=gid || g[1]!=gid || g[2]!=gid || u[0]!=uid || u[1]!=uid || u[2]!=uid ||
        unveil(PROGRAM,"x") || unveil("/usr/libexec/ld.so","rx") || unveil("/usr/lib","r") || unveil("/var/empty","r") ||
        unveil(NULL,NULL) || pledge("stdio rpath prot_exec exec","stdio rpath prot_exec")) _exit(78);
    /* No inet/proc/exec/id/sendfd survives exec. This remains an UNQUALIFIED
     * Go/TLS/loader/syscall/descriptor/resource/no-export profile, never proof. */
    execve(PROGRAM,argv,env);_exit(78);
}
static int socket_kind(int fd,int control)
{
    struct sockaddr_storage a;socklen_t n=sizeof(a),v=sizeof(int);int kind=0,flags;
    memset(&a,0,sizeof(a));
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&kind,&v) || v!=sizeof(int) || kind!=SOCK_STREAM ||
        getsockname(fd,(struct sockaddr *)&a,&n) || n>sizeof(a) ||
        (control ? a.ss_family!=AF_UNIX : (a.ss_family!=AF_INET && a.ss_family!=AF_INET6)) ||
        (flags=fcntl(fd,F_GETFL))<0 || !(flags&O_NONBLOCK)) return -1;
    return 0;
}
pid_t arx_guardian_lan_birth(int control,int accepted,int cert,int key)
{
    struct sigaction a;uid_t uid;gid_t gid;pid_t pid;int input[4]={control,accepted,cert,key};
    if(!supported()) return -1;
    for(unsigned i=0;i<4;i++) { if(input[i]<3) return -1;for(unsigned j=0;j<i;j++) if(input[i]==input[j]) return -1; }
    if(socket_kind(control,1) || socket_kind(accepted,0) || principal(&uid,&gid) || program_same() ||
        credential_directory_current() || credential_same(cert,CERT,0444,65536) || credential_same(key,KEY,0400,16384) ||
        sigaction(SIGCHLD,NULL,&a) || a.sa_handler!=SIG_DFL || (a.sa_flags&SA_NOCLDWAIT)) return -1;
    pid=fork();if(pid==0) child(control,accepted,cert,key,uid,gid);return pid;
}
int arx_guardian_lan_wait(pid_t child,int *status)
{
    int result;pid_t observed;
    if(!supported() || child<=1 || !status) return -1;
    observed=waitpid(child,&result,WNOHANG);if(observed==0) return 0;if(observed!=child) return -1;
    if(!WIFEXITED(result) && !WIFSIGNALED(result)) return -1;
    *status=WIFEXITED(result) && WEXITSTATUS(result)==0 ? 0 : 1;return 1;
}
int arx_guardian_lan_signal(pid_t child,int action)
{
    if(!supported() || child<=1 || (action!=1 && action!=2)) return -1;
    return kill(child,action==1 ? SIGTERM : SIGKILL);
}
int arx_guardian_lan_close(int fd) { return !supported() || fd<0 ? -1 : close(fd); }
int arx_guardian_lan_clock(uint64_t *out)
{
    struct timespec n;
    if(!supported() || !out || clock_gettime(CLOCK_MONOTONIC,&n) || n.tv_sec<0 || n.tv_nsec<0 || n.tv_nsec>=1000000000 ||
        (uint64_t)n.tv_sec>(UINT64_MAX-999999999)/1000000000) return -1;
    *out=(uint64_t)n.tv_sec*1000000000+(uint64_t)n.tv_nsec;return 0;
}
#else
int arx_guardian_lan_plan_review(const struct arx_guardian_apply_plan *o,int f,uint32_t t,uint32_t c,const unsigned char (*l)[64],struct arx_guardian_lan_profile *p){(void)o;(void)f;(void)t;(void)c;(void)l;(void)p;return -1;}
int arx_guardian_lan_plan_candidate(struct arx_guardian_activation *o,int f,uint32_t t,uint32_t c,const unsigned char (*l)[64],struct arx_guardian_lan_profile *p){(void)o;(void)f;(void)t;(void)c;(void)l;(void)p;return -1;}
int arx_guardian_lan_plan(int f,uint32_t t,uint32_t c,const unsigned char (*l)[64],struct arx_guardian_lan_profile *p)
{ (void)f;(void)t;(void)c;(void)l;(void)p;errno=ENOTSUP;return -1; }
int arx_guardian_lan_ingress(int f,uint32_t t,int a,const struct arx_guardian_lan_profile *p)
{ (void)f;(void)t;(void)a;(void)p;errno=ENOTSUP;return -1; }
int arx_guardian_lan_listener(const struct arx_guardian_lan_profile *p,int *out) { (void)p;if(out)*out=-1;errno=ENOTSUP;return -1; }
int arx_guardian_lan_accept(int f) { (void)f;errno=ENOTSUP;return -1; }
int arx_guardian_lan_credentials(int *c,int *k) { if(c)*c=-1;if(k)*k=-1;errno=ENOTSUP;return -1; }
pid_t arx_guardian_lan_birth(int a,int b,int c,int d) { (void)a;(void)b;(void)c;(void)d;errno=ENOTSUP;return -1; }
int arx_guardian_lan_wait(pid_t p,int *s) { (void)p;(void)s;errno=ENOTSUP;return -1; }
int arx_guardian_lan_signal(pid_t p,int a) { (void)p;(void)a;errno=ENOTSUP;return -1; }
int arx_guardian_lan_close(int f) { (void)f;errno=ENOTSUP;return -1; }
int arx_guardian_lan_clock(uint64_t *p) { (void)p;errno=ENOTSUP;return -1; }
#endif
#ifndef ARX_RUNTIME_SEALED
int arx_guardian_lan_platform_admission(void) { return -1; }
#endif
