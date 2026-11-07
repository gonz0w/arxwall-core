/* SPDX-License-Identifier: BSD-3-Clause */
/* Independent disposable native process meter. No Core headers or imports. */
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/proc.h>
#include <stdatomic.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct sample { struct kinfo_proc p; uint64_t user, system, cpu, rss, child; };
static uint64_t page_bytes;

static int sample(pid_t pid, struct sample *s) {
	size_t size = sizeof(s->p);
	int mib[] = {CTL_KERN,KERN_PROC,KERN_PROC_PID,pid,sizeof(s->p),1};
	memset(s,0,sizeof(*s));
	if (sysctl(mib,6,&s->p,&size,NULL,0) || size!=sizeof(s->p) ||
	    s->p.p_pid!=pid || s->p.p_uvalid!=1 || s->p.p_vm_rssize<=0 ||
	    !s->p.p_ustart_sec || s->p.p_ustart_usec>=1000000 ||
	    s->p.p_uutime_usec>=1000000 || s->p.p_ustime_usec>=1000000 ||
	    (s->p.p_psflags & (PS_ZOMBIE|PS_EMBRYO|PS_EXITING|PS_TRACED)) ||
	    s->p.p_stat==SSTOP || s->p.p_stat==SDEAD) return 1;
	s->user=(uint64_t)s->p.p_uutime_sec*1000000+s->p.p_uutime_usec;
	s->system=(uint64_t)s->p.p_ustime_sec*1000000+s->p.p_ustime_usec;
	s->cpu=s->user+s->system;
	s->rss=(uint64_t)s->p.p_vm_rssize*page_bytes;
	s->child=(uint64_t)s->p.p_uctime_sec*1000000+s->p.p_uctime_usec;
	return 0;
}
static int print_children(const struct sample *s) {
	if (s->p.p_uctime_usec>=1000000) return 1;
	return printf("{\"version\":2,\"kind\":\"independent-native-process-and-reaped-child-resources\","
	    "\"identity\":[%" PRIu64 ",%u],\"ids\":[%u,%u,%u,%u,%u,%u],"
	    "\"rss_pages\":%d,\"page_bytes\":%" PRIu64 ",\"rss_bytes\":%" PRIu64 ","
	    "\"user_cpu_us\":%" PRIu64 ",\"system_cpu_us\":%" PRIu64 ","
	    "\"cpu_us\":%" PRIu64 ",\"reaped_child_cpu_us\":%" PRIu64 ",\"live\":true}",
	    s->p.p_ustart_sec,s->p.p_ustart_usec,s->p.p_ruid,s->p.p_uid,s->p.p_svuid,
	    s->p.p_rgid,s->p.p_gid,s->p.p_svgid,s->p.p_vm_rssize,page_bytes,s->rss,
	    s->user,s->system,s->cpu,s->child)<0;
}
static int print_sample(const struct sample *s) {
	return printf("{\"version\":1,\"kind\":\"independent-native-process-resources\","
	    "\"identity\":[%" PRIu64 ",%u],\"ids\":[%u,%u,%u,%u,%u,%u],"
	    "\"rss_pages\":%d,\"page_bytes\":%" PRIu64 ",\"rss_bytes\":%" PRIu64 ","
	    "\"user_cpu_us\":%" PRIu64 ",\"system_cpu_us\":%" PRIu64 ","
	    "\"cpu_us\":%" PRIu64 ",\"live\":true}",s->p.p_ustart_sec,
	    s->p.p_ustart_usec,s->p.p_ruid,s->p.p_uid,s->p.p_svuid,
	    s->p.p_rgid,s->p.p_gid,s->p.p_svgid,s->p.p_vm_rssize,
	    page_bytes,s->rss,s->user,s->system,s->cpu)<0;
}
static int usage_cpu(int who, uint64_t *cpu) {
	struct rusage r;
	if (getrusage(who,&r) || r.ru_utime.tv_sec<0 || r.ru_stime.tv_sec<0 ||
	    r.ru_utime.tv_usec<0 || r.ru_utime.tv_usec>=1000000 ||
	    r.ru_stime.tv_usec<0 || r.ru_stime.tv_usec>=1000000) return 1;
	*cpu=(uint64_t)r.ru_utime.tv_sec*1000000+r.ru_utime.tv_usec+
	    (uint64_t)r.ru_stime.tv_sec*1000000+r.ru_stime.tv_usec;
	return 0;
}
static int monotonic_ns(uint64_t *value) {
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec<0 || t.tv_nsec<0 ||
	    t.tv_nsec>=1000000000) return 1;
	*value=(uint64_t)t.tv_sec*1000000000+t.tv_nsec;
	return 0;
}
struct work { uint64_t cpu; int passed; _Atomic int ready, release, alive; };
static void *worker(void *argument) {
	struct work *w=argument;
	uint64_t before, now, start, wall;
	volatile uint64_t burn=1;
	if (usage_cpu(RUSAGE_THREAD,&before) || monotonic_ns(&start)) { atomic_store(&w->ready,2);return NULL; }
	atomic_store(&w->alive,1);
	for (;;) {
		for (int i=0;i<65536;i++) burn=burn*1664525+1013904223;
		if (usage_cpu(RUSAGE_THREAD,&now) || now<before ||
		    monotonic_ns(&wall) || wall<start || wall-start>=2000000000) break;
		if (now-before>=100000) {
			w->cpu=now-before;w->passed=1;atomic_store(&w->ready,1);
			while (!atomic_load(&w->release)) {
				struct timespec pause={0,1000000};
				if (monotonic_ns(&wall) || wall<start || wall-start>=2000000000) { w->passed=0;break; }
				nanosleep(&pause,NULL);
			}
			break;
		}
	}
	atomic_store(&w->alive,0);
	if (!atomic_load(&w->ready)) atomic_store(&w->ready,2);
	return NULL;
}
static int selftest(void) {
	struct sample before, touched, live, after;
	struct work w={0};
	pthread_t thread;
	uint64_t lower, upper, start, wall;
	const size_t bytes=8*1024*1024;
	volatile unsigned char *memory;
	if (sample(getpid(),&before)) return 1;
	memory=calloc(1,bytes);
	if (!memory) return 1;
	for (size_t i=0;i<bytes;i+=page_bytes) memory[i]=(unsigned char)(i/page_bytes)+1;
	if (sample(getpid(),&touched) || touched.rss<before.rss ||
	    touched.rss-before.rss<4*1024*1024 || monotonic_ns(&start) ||
	    pthread_create(&thread,NULL,worker,&w)) return 1;
	while (!atomic_load(&w.ready)) {
		struct timespec pause={0,1000000};
		if (monotonic_ns(&wall) || wall<start || wall-start>=2000000000) break;
		nanosleep(&pause,NULL);
	}
	int live_ok=atomic_load(&w.ready)==1 && atomic_load(&w.alive) &&
	    !sample(getpid(),&live) && atomic_load(&w.alive) && live.cpu>=before.cpu &&
	    live.cpu-before.cpu+1000>=w.cpu && live.p.p_ustart_sec==before.p.p_ustart_sec &&
	    live.p.p_ustart_usec==before.p.p_ustart_usec;
	atomic_store(&w.release,1);
	if (pthread_join(thread,NULL) || !live_ok || !w.passed ||
	    usage_cpu(RUSAGE_SELF,&lower) || sample(getpid(),&after) ||
	    usage_cpu(RUSAGE_SELF,&upper) || after.cpu<lower || after.cpu>upper ||
	    after.cpu<live.cpu || after.cpu-before.cpu+1000<w.cpu ||
	    before.p.p_ustart_sec!=after.p.p_ustart_sec ||
	    before.p.p_ustart_usec!=after.p.p_ustart_usec) return 1;
	if (printf("{\"version\":1,\"kind\":\"independent-native-resource-meter-selftest\","
	    "\"checks\":[\"exact-kernel-process-identity\",\"rss-native-page-units-and-touch-growth\","
	    "\"process-cpu-includes-live-and-joined-worker\",\"cpu-getrusage-self-bracket\"],"
	    "\"page_bytes\":%" PRIu64 ",\"touched_bytes\":%zu,\"rss_growth_bytes\":%" PRIu64 ","
	    "\"worker_cpu_us\":%" PRIu64 ",\"live_process_cpu_growth_us\":%" PRIu64 ",\"process_cpu_growth_us\":%" PRIu64 ","
	    "\"cpu_bracket\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],\"sample\":",
	    page_bytes,bytes,touched.rss-before.rss,w.cpu,live.cpu-before.cpu,after.cpu-before.cpu,
	    lower,after.cpu,upper)<0 || print_sample(&after) || printf("}\n")<0) return 1;
	free((void *)memory);
	return 0;
}
static int ready_read(int fd, void *value, size_t bytes) {
	struct pollfd p={fd,POLLIN,0};
	return poll(&p,1,2500)!=1 || !(p.revents&POLLIN) ||
	    read(fd,value,bytes)!=(ssize_t)bytes;
}
static int same_birth(const struct sample *a, const struct sample *b) {
	return a->p.p_ustart_sec==b->p.p_ustart_sec &&
	    a->p.p_ustart_usec==b->p.p_ustart_usec;
}
/* This process has no prior children. The live child holds at a pipe after
 * burning CPU; only an explicit release lets it exit and be waited for. */
static int child_selftest(void) {
	struct sample before, live, after, gone, child_before, child_after;
	struct rusage waited;
	uint64_t child_cpu=0, lower, upper, waited_cpu, start, wall;
	int result[2], release[2], status, ok=0;
	pid_t child, reaped;
	char marker='x';
	if (signal(SIGPIPE,SIG_IGN)==SIG_ERR || sample(getpid(),&before) ||
	    before.p.p_uctime_usec>=1000000 || before.child!=0 ||
	    pipe(result)) return 1;
	if (pipe(release)) { close(result[0]);close(result[1]);return 1; }
	child=fork();
	if (child==-1) goto done;
	if (!child) {
		volatile uint64_t burn=1;
		close(result[0]);close(release[1]);
		if (monotonic_ns(&start)) _exit(1);
		for (;;) {
			for (int i=0;i<65536;i++) burn=burn*1664525+1013904223;
			if (usage_cpu(RUSAGE_SELF,&child_cpu) || monotonic_ns(&wall) ||
			    wall<start || wall-start>=2000000000) _exit(1);
			if (child_cpu>=100000) break;
		}
		if (write(result[1],&child_cpu,sizeof(child_cpu))!=(ssize_t)sizeof(child_cpu) ||
		    ready_read(release[0],&marker,1) || marker!='x') _exit(1);
		_exit(0);
	}
	close(result[1]);result[1]=-1;
	close(release[0]);release[0]=-1;
	if (ready_read(result[0],&child_cpu,sizeof(child_cpu)) || child_cpu<100000 ||
	    sample(child,&child_before) || child_before.p.p_ppid!=getpid() ||
	    sample(getpid(),&live) || !same_birth(&before,&live) ||
	    sample(child,&child_after) || !same_birth(&child_before,&child_after) ||
	    child_before.cpu<child_cpu || child_after.cpu<child_before.cpu ||
	    live.child!=before.child || live.p.p_uctime_usec>=1000000 ||
	    write(release[1],&marker,1)!=1) goto reap;
	if (wait4(child,&status,0,&waited)!=child) goto reap;
	reaped=child;
	child=-1; /* The exact owned child is now reaped, even if validation fails. */
	if (!WIFEXITED(status) || WEXITSTATUS(status)!=0 ||
	    waited.ru_utime.tv_sec<0 || waited.ru_stime.tv_sec<0 ||
	    waited.ru_utime.tv_usec<0 || waited.ru_utime.tv_usec>=1000000 ||
	    waited.ru_stime.tv_usec<0 || waited.ru_stime.tv_usec>=1000000) goto done;
	waited_cpu=(uint64_t)waited.ru_utime.tv_sec*1000000+waited.ru_utime.tv_usec+
	    (uint64_t)waited.ru_stime.tv_sec*1000000+waited.ru_stime.tv_usec;
	if (waited_cpu<child_cpu || usage_cpu(RUSAGE_CHILDREN,&lower) ||
	    sample(getpid(),&after) || usage_cpu(RUSAGE_CHILDREN,&upper) ||
	    !same_birth(&before,&after) || after.p.p_uctime_usec>=1000000 ||
	    after.child<before.child || after.child-before.child!=waited_cpu ||
	    after.child<lower || after.child>upper) goto done;
	/* wait4 above consumed this PID. No process metadata is emitted publicly. */
	if (!sample(reaped,&gone)) goto done;
	if (printf("{\"version\":1,\"kind\":\"independent-native-reaped-child-calibration\","
	    "\"checks\":[\"same-parent-lifetime\",\"live-child-cpu-excluded\","
	    "\"reaped-child-cpu-matches-wait4\",\"child-cpu-getrusage-children-bracket\","
	    "\"owned-child-reaped-and-pid-refused\"],"
	    "\"child_cpu_us\":%" PRIu64 ",\"live_child_delta_us\":%" PRIu64 ","
	    "\"wait4_cpu_us\":%" PRIu64 ",\"reaped_child_delta_us\":%" PRIu64 ","
	    "\"cpu_bracket\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],\"sample\":",
	    child_cpu,live.child-before.child,waited_cpu,after.child-before.child,
	    lower,after.child,upper)<0 || print_children(&after) || printf("}\n")<0) goto done;
	ok=1;
reap:
	if (child>0) {
		kill(child,SIGKILL);
		while (waitpid(child,&status,0)==-1 && errno==EINTR) {}
	}
done:
	for (int i=0;i<2;i++) { if (result[i]>=0) close(result[i]);if (release[i]>=0) close(release[i]); }
	return !ok;
}
int main(int argc,char **argv) {
	const char *error=NULL;
	struct sample s;
	pid_t pid=0;
	int test, children, child_test;
	if (getuid()!=0 || geteuid()!=0 || (argc!=2 && argc!=3)) return 1;
	test=argc==2 && !strcmp(argv[1],"selftest");
	child_test=argc==2 && !strcmp(argv[1],"child-selftest");
	children=argc==3 && !strcmp(argv[1],"children");
	if (argc==3 && !children) return 1;
	if (!test && !child_test) {
		const char *argument=argv[children ? 2:1];
		pid=strtonum(argument,1,INT32_MAX,&error);
		char canonical[32];
		if (error || snprintf(canonical,sizeof(canonical),"%d",pid)<=0 ||
		    strcmp(canonical,argument)) return 1;
	}
	page_bytes=getpagesize();
	if (page_bytes!=4096 || pledge(child_test ? "stdio ps proc":"stdio ps",NULL)) return 1;
	if (test) { if (selftest()) return 1; }
	else if (child_test) { if (child_selftest()) return 1; }
	else if (sample(pid,&s) || (children ? print_children(&s):print_sample(&s)) || printf("\n")<0) return 1;
	return fflush(stdout) || ferror(stdout) ? 1:0;
}
