/* SPDX-License-Identifier: BSD-3-Clause */
#include "install-platform.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#if defined(__OpenBSD__) && defined(__amd64__) && !defined(ARX_INSTALL_CONTEXT_TEST)
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int supported(void)
{
	struct utsname host;
	return !getuid() && !geteuid() && !getgid() && !getegid() && !uname(&host) &&
	    !strcmp(host.sysname, "OpenBSD") && !strcmp(host.release, "8.0") && !strcmp(host.machine, "amd64");
}
static int equal(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode &&
	    a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_nlink == b->st_nlink &&
	    a->st_size == b->st_size && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
	    a->st_mtim.tv_nsec == b->st_mtim.tv_nsec && a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
	    a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
int arx_guardian_install_stage(int store, enum arx_guardian_store_slot slot)
{
	const char *name;
	if (!supported()) return -1;
	if (slot == ARX_GUARDIAN_INITIAL_INSTALL_PF) name = "initial.install.pf";
	else if (slot == ARX_GUARDIAN_CANDIDATE_INSTALL_PF) name = "candidate.install.pf";
	else return -1;
	return openat(store, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
}
int arx_guardian_install_program(void)
{
	if (!supported()) return -1;
	/* Caller records every returned descriptor before validation/one close. */
	return open("/sbin/pfctl", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
}
/* Stock OpenBSD 8.0 installs base executables as root:bin (GID 7). */
#define ARX_OPENBSD_BASE_BIN_GID 7

int arx_guardian_install_program_same(int fd)
{
	struct stat root, sbin, name, opened;
	if (!supported() || fd < 3 || lstat("/", &root) || lstat("/sbin", &sbin) ||
	    lstat("/sbin/pfctl", &name) || fstat(fd, &opened)) return -1;
	if (!S_ISDIR(root.st_mode) || root.st_uid || root.st_gid || (root.st_mode & 07777) != 0755 ||
	    !S_ISDIR(sbin.st_mode) || sbin.st_uid || sbin.st_gid || (sbin.st_mode & 07777) != 0755 ||
	    sbin.st_dev != root.st_dev || !S_ISREG(name.st_mode) || name.st_uid ||
	    name.st_gid != ARX_OPENBSD_BASE_BIN_GID ||
	    (name.st_mode & 07777) != 0555 || name.st_nlink != 1 || name.st_dev != sbin.st_dev ||
	    name.st_size <= 0 || !equal(&name, &opened)) return -1;
	/* Root-controlled update exclusion and linked-loader/library/no-descendant
	 * qualification remain required. These path observations do not issue them. */
	return 0;
}
pid_t arx_guardian_install_birth(int input, int program)
{
	struct sigaction action;
	struct stat info;
	struct rlimit files = {128, 128}, core = {0, 0};
	sigset_t empty;
	pid_t child;
	int null, flags;
	char *argv[] = {"/sbin/pfctl", "-N", "-q", "-o", "none", "-f", "-", NULL};
	char *env[] = {"LANG=C", "LC_ALL=C", NULL};
	/* Sole parent, no competing waiter or ignored/auto-reaped SIGCHLD. An actual
	 * negative fork/prebirth refusal means NoChild. Zero never returns to parent. */
	if (!supported() || input < 3 || arx_guardian_install_program_same(program) ||
	    (flags = fcntl(input, F_GETFL)) < 0 || (flags & O_ACCMODE) != O_RDONLY ||
	    fstat(input, &info) || !S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > 1024 * 1024 ||
	    lseek(input, 0, SEEK_SET) != 0 || sigaction(SIGCHLD, NULL, &action) ||
	    action.sa_handler != SIG_DFL || (action.sa_flags & SA_NOCLDWAIT)) return -1;
	child = fork();
	if (child != 0) return child;
	memset(&action, 0, sizeof(action)); action.sa_handler = SIG_DFL;
	if (sigemptyset(&action.sa_mask) || sigemptyset(&empty) || sigprocmask(SIG_SETMASK, &empty, NULL) ||
	    sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL) ||
	    sigaction(SIGCHLD, &action, NULL) || setrlimit(RLIMIT_NOFILE, &files) || setrlimit(RLIMIT_CORE, &core) ||
	    arx_guardian_install_program_same(program)) _exit(78);
	(void)umask(077);
	null = open("/dev/null", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
	if (null < 3 || dup2(input, STDIN_FILENO) != STDIN_FILENO ||
	    dup2(null, STDOUT_FILENO) != STDOUT_FILENO || dup2(null, STDERR_FILENO) != STDERR_FILENO) _exit(78);
	closefrom(3);
	/* No no-proc pledge claim: stock pfctl's required option/rollback ioctls do
	 * not fit the retained release's pf pledge. Only this fixed trusted leaf is
	 * permitted; input, environment and executable are never caller selected. */
	execve("/sbin/pfctl", argv, env);
	_exit(78);
}
int arx_guardian_install_wait(pid_t child, int *status)
{
	int result;
	pid_t observed;
	if (!supported() || child <= 0 || status == NULL) return -1;
	observed = waitpid(child, &result, WNOHANG);
	if (observed == 0) return 0;
	if (observed != child) return -1; /* ECHILD/EINTR is unknown, never retirement. */
	/* WNOHANG may still report a traced stop for this exact PID. Only a
	 * terminal status proves the original child was reaped by this waiter. */
	if (!WIFEXITED(result) && !WIFSIGNALED(result)) return -1;
	*status = WIFEXITED(result) && WEXITSTATUS(result) == 0 ? 0 : 1;
	return 1;
}
int arx_guardian_install_signal(pid_t child, int action)
{
	if (!supported() || child <= 0 || (action != 1 && action != 2)) return -1;
	/* Called only after WNOHANG says this unreaped original child still exists.
	 * It cannot recycle while the sole trusted parent retains the original. */
	return kill(child, action == 1 ? SIGTERM : SIGKILL);
}
int arx_guardian_install_clock(uint64_t *milliseconds)
{
	struct timespec now;
	if (!supported() || milliseconds == NULL || clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0 ||
	    (uint64_t)now.tv_sec > (UINT64_MAX - 999) / 1000 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000) return -1;
	*milliseconds = (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
	return 0;
}
int arx_guardian_install_pause(void)
{
	struct timespec delay = {0, 10000000};
	if (!supported()) return -1;
	return nanosleep(&delay, NULL);
}
int arx_guardian_install_pf(void)
{
	if (!supported()) return -1;
	return open("/dev/pf", O_RDWR | O_NOFOLLOW | O_CLOEXEC);
}
int arx_guardian_install_running(int fd)
{
	struct stat directory, name, opened;
	struct pf_status status;
	int flags;
	if (!supported() || fd < 3 || lstat("/dev", &directory) || lstat("/dev/pf", &name) ||
	    fstat(fd, &opened) || !S_ISDIR(directory.st_mode) || directory.st_uid || directory.st_gid ||
	    (directory.st_mode & 07777) != 0755 || !S_ISCHR(name.st_mode) || name.st_uid || name.st_gid ||
	    (name.st_mode & 07777) != 0600 || !S_ISCHR(opened.st_mode) || opened.st_uid || opened.st_gid ||
	    (opened.st_mode & 07777) != 0600 || major(name.st_rdev) != major(opened.st_rdev) ||
	    minor(name.st_rdev) != 0 || (flags = fcntl(fd, F_GETFL)) < 0 || (flags & O_ACCMODE) != O_RDWR) return -1;
	/* PF is a clone device: an opened clone's minor need not equal the fixed
	 * node's base minor. Its exact native device binding still needs qualification.
	 * Status corroboration is read-only, never implicit PF enablement. */
	memset(&status, 0, sizeof(status));
	return ioctl(fd, DIOCGETSTATUS, &status) || status.running != 1 ? -1 : 0;
}
int arx_guardian_install_states(int fd)
{
	struct pfioc_state_kill states;
	if (!supported()) return -1;
	memset(&states, 0, sizeof(states));
	return ioctl(fd, DIOCCLRSTATES, &states);
}
_Static_assert(sizeof(uint32_t) == 4 &&
    sizeof(((struct pfioc_rule *)0)->action) == sizeof(uint32_t) &&
    sizeof(((struct pfioc_rule *)0)->ticket) == sizeof(uint32_t) &&
    sizeof(((struct pfioc_rule *)0)->nr) == sizeof(uint32_t) &&
    sizeof(((struct pfioc_ruleset *)0)->nr) == sizeof(uint32_t),
    "review changed PF rule-read integer ABI");
_Static_assert(PF_RULE_LABEL_SIZE == ARX_GUARDIAN_INSTALL_LABEL_BYTES &&
    sizeof(((struct pfioc_rule *)0)->rule.label) == ARX_GUARDIAN_INSTALL_LABEL_BYTES,
    "review changed PF rule-read label ABI");
int arx_guardian_install_noanchors(int fd)
{
	struct pfioc_ruleset anchors;
	if (!supported()) return -1;
	memset(&anchors, 0, sizeof(anchors));
	return ioctl(fd, DIOCGETRULESETS, &anchors) || anchors.nr ? -1 : 0;
}
int arx_guardian_install_rules(int fd, uint32_t *ticket, uint32_t *count)
{
	struct pfioc_rule rules;
	if (!supported() || ticket == NULL || count == NULL) return -1;
	memset(&rules, 0, sizeof(rules)); rules.action = PF_GET_NONE;
	if (ioctl(fd, DIOCGETRULES, &rules)) return -1;
	*ticket = rules.ticket; *count = rules.nr;
	return 0;
}
int arx_guardian_install_rule(int fd, uint32_t ticket, uint32_t expected,
    uint32_t *number, unsigned char *label)
{
	struct pfioc_rule rule;
	if (!supported() || number == NULL || label == NULL) return -1;
	memset(&rule, 0, sizeof(rule)); rule.action = PF_GET_NONE; rule.ticket = ticket; rule.nr = expected;
	/* Retained8.0 pf_ioctl checks active.version BEFORE its ticket cursor/ENOENT.
	 * Thus an EOF probe on this SAME live ticket rejects replacement with EBUSY;
	 * no adapter-global cursor or new snapshot can mask that replacement.
	 * Input nr is not random access: the caller checks the actual returned nr. */
	if (ioctl(fd, DIOCGETRULE, &rule)) return errno == ENOENT ? 0 : -1;
	if (rule.anchor[0] || rule.anchor_call[0] || memchr(rule.rule.label, '\0', sizeof(rule.rule.label)) == NULL) return -1;
	*number = rule.nr; memcpy(label, rule.rule.label, ARX_GUARDIAN_INSTALL_LABEL_BYTES);
	return 1;
}
int arx_guardian_install_end(int fd, uint32_t ticket)
{
	if (!supported()) return -1;
	return ioctl(fd, DIOCXEND, &ticket);
}
#else
/* Host fallback has no PF/process/filesystem surrogate. Never run to qualify. */
int arx_guardian_install_stage(int fd, enum arx_guardian_store_slot slot)
{ (void)fd; (void)slot; errno = ENOTSUP; return -1; }
int arx_guardian_install_program(void) { errno = ENOTSUP; return -1; }
int arx_guardian_install_program_same(int fd) { (void)fd; errno = ENOTSUP; return -1; }
pid_t arx_guardian_install_birth(int input, int program)
{ (void)input; (void)program; errno = ENOTSUP; return -1; }
int arx_guardian_install_wait(pid_t child, int *status)
{ (void)child; (void)status; errno = ENOTSUP; return -1; }
int arx_guardian_install_signal(pid_t child, int action)
{ (void)child; (void)action; errno = ENOTSUP; return -1; }
int arx_guardian_install_clock(uint64_t *now) { (void)now; errno = ENOTSUP; return -1; }
int arx_guardian_install_pause(void) { errno = ENOTSUP; return -1; }
int arx_guardian_install_pf(void) { errno = ENOTSUP; return -1; }
int arx_guardian_install_running(int fd) { (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_install_states(int fd) { (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_install_noanchors(int fd) { (void)fd; errno = ENOTSUP; return -1; }
int arx_guardian_install_rules(int fd, uint32_t *ticket, uint32_t *count)
{ (void)fd; (void)ticket; (void)count; errno = ENOTSUP; return -1; }
int arx_guardian_install_rule(int fd, uint32_t ticket, uint32_t expected, uint32_t *number, unsigned char *label)
{ (void)fd; (void)ticket; (void)expected; (void)number; (void)label; errno = ENOTSUP; return -1; }
int arx_guardian_install_end(int fd, uint32_t ticket)
{ (void)fd; (void)ticket; errno = ENOTSUP; return -1; }
#endif

/* Fixed context projection. No selector/map owner or declared facts can be
 * constructed here. The caller retains the actual original PF transaction. */
#if (defined(__OpenBSD__) && defined(__amd64__)) || defined(ARX_INSTALL_CONTEXT_TEST)
#ifndef ARX_INSTALL_CONTEXT_TEST
#include <sys/sysctl.h>
#include <net/route.h>
#include <net/if_dl.h>
#include <sha2.h>
#include <stdlib.h>
#endif
#define CTX_TABLES 128U
#define CTX_ADDRS 65536U
#define CTX_KIFS 1024U
#define CTX_ROUTE_BYTES (4U*1024U*1024U)
_Static_assert(PF_LIMIT_MAX==7 && PFTM_MAX==20 && RTM_VERSION==5 && RTAX_MAX==15,
    "review changed retained context schema");
_Static_assert(sizeof(((struct pf_status *)0)->pf_chksum)==16,
    "review changed PF status checksum shape");
static struct pfr_table ctx_tables[CTX_TABLES+1];
static union {
    unsigned char bytes[CTX_ROUTE_BYTES];
    struct pfr_addr addresses[CTX_ADDRS+1];
    struct pfi_kif interfaces[CTX_KIFS+1];
} ctx_buffer;
_Alignas(uint64_t) static unsigned char ctx_rows[CTX_ADDRS][32];
_Static_assert(sizeof(ctx_buffer)+sizeof(ctx_rows)+sizeof(ctx_tables)<8U*1024U*1024U,
    "fixed context read workspace is not a native RSS/profile proof");
static int ctx_busy;
static int context_supported(void)
{
    struct utsname h;
    return !getuid() && !geteuid() && !getgid() && !getegid() && !uname(&h) &&
        !strcmp(h.sysname,"OpenBSD") && !strcmp(h.release,"8.0") && !strcmp(h.machine,"amd64");
}
static void ctx_integer(SHA2_CTX *h,uint64_t value)
{
    unsigned char b[8];
    for(unsigned i=0;i<8;i++) b[7-i]=(unsigned char)(value>>(8*i));
    SHA256Update(h,b,sizeof(b));
}
static int ctx_text(SHA2_CTX *h,const char *s,size_t cap)
{
    const char *end=memchr(s,0,cap);
    if(end==NULL) return -1;
    ctx_integer(h,(size_t)(end-s));SHA256Update(h,(const unsigned char *)s,(size_t)(end-s));return 0;
}
static int ctx_compare(const void *a,const void *b) { return memcmp(a,b,32); }
static int ctx_sorted(SHA2_CTX *h,size_t count)
{
    if(count>CTX_ADDRS) return -1;
    qsort(ctx_rows,count,32,ctx_compare);ctx_integer(h,count);
    for(size_t i=0;i<count;i++) {
        if(i && !memcmp(ctx_rows[i-1],ctx_rows[i],32)) return -1;
        SHA256Update(h,ctx_rows[i],32);
    }
    return 0;
}
static int ctx_eof(int fd,uint32_t ticket,uint32_t count)
{
    struct pfioc_rule r;
    memset(&r,0,sizeof(r));r.ticket=ticket;r.nr=count;
    /* No new cursor can hide replacement of this SAME original transaction. */
    return ioctl(fd,DIOCGETRULE,&r)==-1 && errno==ENOENT ? 0 : -1;
}
static int ctx_table_compare(const void *a,const void *b)
{ return strcmp(((const struct pfr_table *)a)->pfrt_name,((const struct pfr_table *)b)->pfrt_name); }
static int ctx_native(int fd,uint32_t ticket,uint32_t count,unsigned char out[32])
{
    SHA2_CTX h,row;
    struct pf_status s;
    struct pfioc_ruleset anchors;
    struct pfioc_queue queues;
    struct pfioc_statelim state;
    struct pfioc_sourcelim source;
    struct pfioc_synflwats syn;
    struct pfioc_table table;
    struct pfioc_iface interfaces;
    size_t tables,total=0;
    SHA256Init(&h);SHA256Update(&h,(const unsigned char *)"ARX-NATIVE-CONTEXT-1",20);ctx_integer(&h,ticket);ctx_integer(&h,count);
    memset(&s,0,sizeof(s));memset(&anchors,0,sizeof(anchors));memset(&queues,0,sizeof(queues));
    if(ioctl(fd,DIOCGETSTATUS,&s) || s.running!=1 || ioctl(fd,DIOCGETRULESETS,&anchors) || anchors.nr ||
        ioctl(fd,DIOCGETQUEUES,&queues) || queues.nr) return -1;
    /* Only the fixed compiler's unqueued/unnamed-limit profile is supported.
     * Retained source uses DIFFERENT exact absence errors for these two APIs. */
    memset(&state,0,sizeof(state));state.id=1;
    if(ioctl(fd,DIOCGETNSTATELIM,&state)!=-1 || errno!=ENOENT) return -1;
    memset(&source,0,sizeof(source));source.id=1;
    if(ioctl(fd,DIOCGETNSOURCELIM,&source)!=-1 || errno!=ESRCH) return -1;
    ctx_integer(&h,s.running);ctx_integer(&h,s.debug);ctx_integer(&h,s.hostid);
    ctx_integer(&h,s.reass);ctx_integer(&h,s.syncookies_mode);
    if(ctx_text(&h,s.ifname,sizeof(s.ifname))) return -1;
    SHA256Update(&h,s.pf_chksum,sizeof(s.pf_chksum));
    for(int i=0;i<PF_LIMIT_MAX;i++) {
        struct pfioc_limit limit;memset(&limit,0,sizeof(limit));limit.index=i;
        if(ioctl(fd,DIOCGETLIMIT,&limit) || limit.index!=i) return -1;
        ctx_integer(&h,limit.limit);
    }
    for(int i=0;i<PFTM_MAX;i++) {
        struct pfioc_tm timeout;memset(&timeout,0,sizeof(timeout));timeout.timeout=i;
        if(ioctl(fd,DIOCGETTIMEOUT,&timeout) || timeout.timeout!=i || timeout.seconds<0) return -1;
        ctx_integer(&h,(unsigned)timeout.seconds);
    }
    memset(&syn,0,sizeof(syn));
    if(ioctl(fd,DIOCGETSYNFLWATS,&syn)) return -1;
    ctx_integer(&h,syn.hiwat);ctx_integer(&h,syn.lowat);
    memset(&interfaces,0,sizeof(interfaces));interfaces.pfiio_esize=sizeof(struct pfi_kif);
    interfaces.pfiio_size=CTX_KIFS+1;interfaces.pfiio_buffer=ctx_buffer.interfaces;
    if(ioctl(fd,DIOCIGETIFACES,&interfaces) || interfaces.pfiio_size<0 || interfaces.pfiio_size>(int)CTX_KIFS) return -1;
    for(int i=0;i<interfaces.pfiio_size;i++) {
        struct pfi_kif *k=&ctx_buffer.interfaces[i];SHA256Init(&row);
        if(ctx_text(&row,k->pfik_name,sizeof(k->pfik_name))) return -1;
        ctx_integer(&row,(uint32_t)k->pfik_flags);ctx_integer(&row,(uint32_t)k->pfik_flags_new);
        SHA256Final(ctx_rows[i],&row);
    }
    if(ctx_sorted(&h,(size_t)interfaces.pfiio_size)) return -1;
    memset(&table,0,sizeof(table));table.pfrio_esize=sizeof(struct pfr_table);
    table.pfrio_size=CTX_TABLES+1;table.pfrio_buffer=ctx_tables;
    if(ioctl(fd,DIOCRGETTABLES,&table) || table.pfrio_size<0 || table.pfrio_size>(int)CTX_TABLES) return -1;
    tables=(size_t)table.pfrio_size;
    for(size_t i=0;i<tables;i++) {
        if(!memchr(ctx_tables[i].pfrt_name,0,sizeof(ctx_tables[i].pfrt_name)) ||
            ctx_tables[i].pfrt_anchor[0] || strncmp(ctx_tables[i].pfrt_name,"arx_",4) ||
            !(ctx_tables[i].pfrt_flags&PFR_TFLAG_CONST) ||
            (ctx_tables[i].pfrt_flags&~PFR_TFLAG_ALLMASK)) return -1;
    }
    qsort(ctx_tables,tables,sizeof(ctx_tables[0]),ctx_table_compare);ctx_integer(&h,tables);
    for(size_t i=0;i<tables;i++) {
        if(i && !strcmp(ctx_tables[i-1].pfrt_name,ctx_tables[i].pfrt_name)) return -1;
        if(ctx_text(&h,ctx_tables[i].pfrt_name,sizeof(ctx_tables[i].pfrt_name))) return -1;
        ctx_integer(&h,ctx_tables[i].pfrt_flags);
        memset(&table,0,sizeof(table));
        /* GETADDRS validates allowedflags=0 even though GETTABLES reports
         * CONST/ACTIVE/reference flags. Copy the fixed identity only. */
        memcpy(table.pfrio_table.pfrt_name,ctx_tables[i].pfrt_name,sizeof(table.pfrio_table.pfrt_name));
        table.pfrio_esize=sizeof(struct pfr_addr);table.pfrio_size=CTX_ADDRS+1;table.pfrio_buffer=ctx_buffer.addresses;
        if(ioctl(fd,DIOCRGETADDRS,&table) || table.pfrio_size<0 || table.pfrio_size>(int)(CTX_ADDRS-total)) return -1;
        total+=(size_t)table.pfrio_size;
        for(int j=0;j<table.pfrio_size;j++) {
            struct pfr_addr *a=&ctx_buffer.addresses[j];unsigned width;
            if(a->pfra_af==AF_INET) width=4;else if(a->pfra_af==AF_INET6) width=16;else return -1;
            if(a->pfra_net>width*8 || a->pfra_not || a->pfra_type!=PFRKE_PLAIN || a->pfra_ifname[0] || a->pfra_weight) return -1;
            const unsigned char *ip=(const unsigned char *)&a->pfra_u;
            for(unsigned bit=a->pfra_net;bit<width*8;bit++) if(ip[bit/8]&(128U>>(bit%8))) return -1;
            SHA256Init(&row);ctx_integer(&row,width);ctx_integer(&row,a->pfra_net);
            SHA256Update(&row,ip,width);SHA256Final(ctx_rows[j],&row);
        }
        if(ctx_sorted(&h,(size_t)table.pfrio_size)) return -1;
    }
    SHA256Final(out,&h);return 0;
}

/* sockaddr projections include only typed identity/address fields. Never hash
 * kernel padding, pointers, route use/ref counts or packet/byte counters. */
static int ctx_address(SHA2_CTX *h,const unsigned char *p,size_t n,int family,int mask)
{
    unsigned char ip[16]={0};size_t width,offset;
    if(mask) {
        if(family!=AF_INET && family!=AF_INET6) return -1;
        width=family==AF_INET ? 4U:16U;
        offset=family==AF_INET ? offsetof(struct sockaddr_in,sin_addr):offsetof(struct sockaddr_in6,sin6_addr);
        size_t cap=family==AF_INET ? sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6);
        if(n>cap || (n>1 && p[1]!=0 && p[1]!=family)) return -1;
        for(size_t i=2;i<n;i++) if((i<offset || i>=offset+width) && p[i]) return -1;
        if(n>offset) memcpy(ip,p+offset,n-offset<width ? n-offset:width);
        unsigned prefix=0;int zero=0;
        for(size_t bit=0;bit<width*8;bit++) {int set=(ip[bit/8]&(128U>>(bit%8)))!=0;if(set&&zero)return -1;if(set)prefix++;else zero=1;}
        ctx_integer(h,prefix);return 0;
    }
    if(n<2) return -1;
    if(family!=AF_UNSPEC && p[1]!=AF_LINK && p[1]!=family) return -1;
    ctx_integer(h,p[1]);
    if(p[1]==AF_INET) {
        struct sockaddr_in a;if(n!=sizeof(a))return -1;memcpy(&a,p,sizeof(a));
        if(a.sin_port) return -1;SHA256Update(h,(const unsigned char *)&a.sin_addr,sizeof(a.sin_addr));return 0;
    }
    if(p[1]==AF_INET6) {
        struct sockaddr_in6 a;if(n!=sizeof(a))return -1;memcpy(&a,p,sizeof(a));
        if(a.sin6_port || a.sin6_flowinfo) return -1;
        SHA256Update(h,(const unsigned char *)&a.sin6_addr,sizeof(a.sin6_addr));ctx_integer(h,a.sin6_scope_id);return 0;
    }
    if(p[1]==AF_LINK) {
        struct sockaddr_dl a;size_t used;
        if(n<offsetof(struct sockaddr_dl,sdl_data) || n>sizeof(a)) return -1;
        memset(&a,0,sizeof(a));memcpy(&a,p,n);used=(size_t)a.sdl_nlen+a.sdl_alen+a.sdl_slen;
        if(used>sizeof(a.sdl_data) || offsetof(struct sockaddr_dl,sdl_data)+used>n) return -1;
        ctx_integer(h,a.sdl_index);ctx_integer(h,a.sdl_type);ctx_integer(h,a.sdl_nlen);
        ctx_integer(h,a.sdl_alen);ctx_integer(h,a.sdl_slen);SHA256Update(h,(const unsigned char *)a.sdl_data,used);return 0;
    }
    return -1;
}
static int ctx_addresses(SHA2_CTX *h,const unsigned char *p,size_t n,unsigned bits,int family,unsigned allowed)
{
    if(bits&~allowed) return -1;
    for(unsigned i=0;i<RTAX_MAX;i++) if(bits&(1U<<i)) {
        if(n<sizeof(long)) return -1;
        size_t len=p[0],step=len ? (len+sizeof(long)-1)&~(sizeof(long)-1):sizeof(long);
        if(step>n || len>n) return -1;
        if(i==RTAX_DST && family!=AF_UNSPEC && (len<2 || p[1]!=family)) return -1;
        ctx_integer(h,i);
        if(i==RTAX_BRD && !len) {
            /* OpenBSD can emit a zero sockaddr for the optional broadcast
             * slot. Bind its absence as a distinct value. */
            for(size_t j=0;j<step;j++) if(p[j]) return -1;
            ctx_integer(h,AF_UNSPEC);
        } else if(ctx_address(h,p,len,family,i==RTAX_NETMASK)) return -1;
        p+=step;n-=step;
    }
    /* rtm_msg2 aligns the COMPLETE message after sockaddr rounding; an
     * ifa_msghdr need not itself be natural-word aligned. Ignore only that
     * bounded zero tail, never arbitrary trailing payload. */
    if(n>=sizeof(long)) return -1;
    while(n--) if(*p++) return -1;
    return 0;
}
static uint64_t ctx_route_expiry(const struct rt_msghdr *route)
{
    const int neighbor = RTF_HOST | RTF_LLINFO;
    /* The kernel projects a cached or cloned neighbor's monotonic deadline into wall
     * time. Consecutive dumps can differ by a second for the same entry.
     * Keep whether it expires and bind all other fields as before. */
    if ((route->rtm_flags & (neighbor | RTF_STATIC)) == neighbor &&
        (route->rtm_flags & (RTF_CACHED | RTF_CLONED)) && route->rtm_rmx.rmx_expire > 0)
        return 1;
    return (uint64_t)route->rtm_rmx.rmx_expire;
}

static int ctx_topology(unsigned char out[32])
{
    SHA2_CTX h,row;
    size_t rows=0,interfaces=0,addresses=0,routes=0,length;
    struct rt_tableinfo table;
    int table_mib[]={CTL_NET,PF_ROUTE,0,AF_UNSPEC,NET_RT_TABLE,0};
    length=sizeof(table);memset(&table,0,sizeof(table));
    if(sysctl(table_mib,6,&table,&length,NULL,0) || length!=sizeof(table) || table.rti_tableid || table.rti_domainid) return -1;
    for(unsigned pass=0;pass<3;pass++) {
        int family=pass==0 ? AF_UNSPEC:pass==1 ? AF_INET:AF_INET6;
        int mib[]={CTL_NET,PF_ROUTE,0,family,pass==0 ? NET_RT_IFLIST:NET_RT_DUMP,0,0};
        length=sizeof(ctx_buffer.bytes);
        if(sysctl(mib,7,ctx_buffer.bytes,&length,NULL,0) || length>sizeof(ctx_buffer.bytes)) return -1;
        size_t at=0;
        while(at<length) {
            unsigned char *p=ctx_buffer.bytes+at;uint16_t size,header;int bits;
            if(length-at<8 || rows>=128U+1024U+4096U) return -1;
            memcpy(&size,p,2);memcpy(&header,p+4,2);
            if(size<8 || size>length-at || p[2]!=RTM_VERSION) return -1;
            SHA256Init(&row);ctx_integer(&row,p[3]);ctx_integer(&row,family);
            if(pass==0 && p[3]==RTM_IFINFO) {
                struct if_msghdr m;
                if(header!=sizeof(m) || size<header || ++interfaces>128) return -1;
                memcpy(&m,p,sizeof(m));bits=m.ifm_addrs;
                if(!m.ifm_index || m.ifm_tableid || m.ifm_data.ifi_rdomain || bits!=RTA_IFP) return -1;
                ctx_integer(&row,m.ifm_index);ctx_integer(&row,(uint32_t)m.ifm_flags);ctx_integer(&row,(uint32_t)m.ifm_xflags);
                ctx_integer(&row,m.ifm_data.ifi_type);ctx_integer(&row,m.ifm_data.ifi_link_state);
                ctx_integer(&row,m.ifm_data.ifi_mtu);ctx_integer(&row,m.ifm_data.ifi_metric);
                if(ctx_addresses(&row,p+header,size-header,(unsigned)bits,AF_UNSPEC,RTA_IFP)) return -1;
            } else if(pass==0 && p[3]==RTM_NEWADDR) {
                struct ifa_msghdr m;
                if(header!=sizeof(m) || size<header || ++addresses>1024) return -1;
                memcpy(&m,p,sizeof(m));bits=m.ifam_addrs;
                if(!m.ifam_index || m.ifam_tableid || !(bits&RTA_IFA)) return -1;
                const unsigned char *a=p+header;size_t left=size-header;int af=0;
                for(unsigned i=0;i<RTAX_MAX;i++) if((unsigned)bits&(1U<<i)) {
                    if(left<sizeof(long))return -1;
                    size_t step=a[0] ? (a[0]+sizeof(long)-1)&~(sizeof(long)-1):sizeof(long);
                    if(step>left)return -1;if(i==RTAX_IFA)af=a[1];a+=step;left-=step;
                }
                if(af!=AF_INET && af!=AF_INET6) return -1;
                ctx_integer(&row,m.ifam_index);ctx_integer(&row,(uint32_t)m.ifam_flags);ctx_integer(&row,(uint32_t)m.ifam_metric);
                if(ctx_addresses(&row,p+header,size-header,(unsigned)bits,af,RTA_IFA|RTA_NETMASK|RTA_BRD)) return -1;
            } else if(pass && p[3]==RTM_GET) {
                struct rt_msghdr m;
                if(header!=sizeof(m) || size<header || ++routes>4096) return -1;
                memcpy(&m,p,sizeof(m));bits=m.rtm_addrs;
                if(m.rtm_tableid || m.rtm_errno || m.rtm_mpls || !(bits&RTA_DST)) return -1;
                ctx_integer(&row,m.rtm_index);ctx_integer(&row,m.rtm_priority);ctx_integer(&row,(uint32_t)m.rtm_flags);
                ctx_integer(&row,m.rtm_rmx.rmx_mtu);ctx_integer(&row,m.rtm_rmx.rmx_locks);ctx_integer(&row,ctx_route_expiry(&m));
                if(ctx_addresses(&row,p+header,size-header,(unsigned)bits,family,RTA_DST|RTA_GATEWAY|RTA_NETMASK|RTA_IFP|RTA_IFA)) return -1;
            } else return -1;
            SHA256Final(ctx_rows[rows++],&row);at+=size;
        }
    }
    if(!interfaces) return -1;
    SHA256Init(&h);SHA256Update(&h,(const unsigned char *)"ARX-TOPOLOGY-CONTEXT-1",22);
    if(ctx_sorted(&h,rows)) return -1;
    SHA256Final(out,&h);return 0;
}
int arx_guardian_install_context_capture(int fd,uint32_t ticket,uint32_t count,
    struct arx_guardian_install_context *out)
{
    struct arx_guardian_install_context a,b;int result=-1;
    if(out==NULL) return -1;memset(out,0,sizeof(*out));
    if(ctx_busy || !context_supported() || fd<3 || !ticket || !count || count>4096) return -1;
    ctx_busy=1;
    if(!ctx_eof(fd,ticket,count) && !ctx_native(fd,ticket,count,a.native) && !ctx_topology(a.topology) &&
        !ctx_eof(fd,ticket,count) && !ctx_native(fd,ticket,count,b.native) && !ctx_topology(b.topology) &&
        !ctx_eof(fd,ticket,count) && !memcmp(&a,&b,sizeof(a))) { *out=a;result=0; }
    ctx_busy=0;return result;
}
int arx_guardian_install_entropy(unsigned char out[32])
{
    unsigned char value[32],zero[32]={0};
    if(out==NULL) return -1;memset(out,0,32);
    if(!context_supported() || getentropy(value,sizeof(value)) || !memcmp(value,zero,32)) return -1;
    memcpy(out,value,32);return 0;
}
#if defined(__OpenBSD__) && defined(__amd64__) && !defined(ARX_INSTALL_CONTEXT_TEST)
#include "observed-private.inc"
#else
int arx_guardian_install_observed_capture(struct arx_guardian_install_owner *o,int fd,uint32_t t,uint32_t c,
 unsigned char *b,size_t cap,size_t *n,struct arx_guardian_install_context *out)
{(void)o;(void)fd;(void)t;(void)c;(void)b;(void)cap;if(n)*n=0;if(out)memset(out,0,sizeof(*out));return -1;}
#endif
#else
int arx_guardian_install_context_capture(int fd,uint32_t ticket,uint32_t count,
    struct arx_guardian_install_context *out)
{ (void)fd;(void)ticket;(void)count;if(out) memset(out,0,sizeof(*out));return -1; }
int arx_guardian_install_entropy(unsigned char out[32])
{ if(out) memset(out,0,32);return -1; }
int arx_guardian_install_observed_capture(struct arx_guardian_install_owner *o,int fd,uint32_t t,uint32_t c,
 unsigned char *b,size_t cap,size_t *n,struct arx_guardian_install_context *out)
{(void)o;(void)fd;(void)t;(void)c;(void)b;(void)cap;if(n)*n=0;if(out)memset(out,0,sizeof(*out));return -1;}
#endif
