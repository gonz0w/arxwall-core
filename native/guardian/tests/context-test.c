/* SPDX-License-Identifier: BSD-3-Clause */
/*8.0 closure source expectations authored before guard edits, NOT RUN. The
 * intercepted field/digest views are not native ABI or observation evidence. */
/* Admitted-target build: ARX_INSTALL_CONTEXT_TEST and forced include
 * tests/context-test-ops.h for this file/install-platform.c. That explicit
 * synthetic context-only mode selects refusal stubs for unrelated providers,
 * avoiding real PF header/type collisions without undefining target macros.
 * Added modes guard-{79,current,system,machine,uname}/nonroot-{euid,gid,egid}
 * expect zero failure DATA. Native-header compilation is a separate unrun gate. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error OpenBSD8 amd64 test executor required; no host validation permission
#endif
#include "../install-platform.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"context fixture line%d\n",__LINE__);exit(1);}}while(0)
static const char *mode;
static unsigned calls,native_pass,topology_pass,entropy_calls,eof_calls;
static int is(const char *s){return !strcmp(mode,s);}
static void call(void){CHECK(++calls<2000);}
void arxctx_init(SHA2_CTX *h){h->value=UINT64_C(1469598103934665603);}
void arxctx_update(SHA2_CTX *h,const unsigned char *p,size_t n){const unsigned char *b=p;for(size_t i=0;i<n;i++){h->value^=b[i];h->value*=UINT64_C(1099511628211);}}
void arxctx_final(unsigned char out[32],SHA2_CTX *h){for(unsigned i=0;i<32;i++){h->value^=h->value>>29;h->value*=UINT64_C(1099511628211);out[i]=(unsigned char)(h->value>>(8*(i%8)));}}
uid_t arxctx_getuid(void){call();return is("nonroot")?1:0;}
uid_t arxctx_geteuid(void){call();return is("nonroot-euid")?1:0;}
gid_t arxctx_getgid(void){call();return is("nonroot-gid")?1:0;}
gid_t arxctx_getegid(void){call();return is("nonroot-egid")?1:0;}
int arxctx_uname(struct utsname *h){call();memset(h,0,sizeof(*h));strcpy(h->sysname,is("guard-system")?"OtherBSD":"OpenBSD");strcpy(h->release,is("guard-79")?"7.9":is("guard-current")?"8.0-current":"8.0");strcpy(h->machine,is("guard-machine")?"arm64":"amd64");return is("guard-uname")?-1:0;}
int arxctx_ioctl(int fd,unsigned long op,...)
{
 va_list ap;void *p;call();CHECK(fd==44);va_start(ap,op);p=va_arg(ap,void *);va_end(ap);
 switch(op){
 case DIOCGETRULE:{struct pfioc_rule *r=p;CHECK(r->ticket==51&&r->nr==4);eof_calls++;errno=is("ticket-drift")&&eof_calls==2?EBUSY:ENOENT;return -1;}
 case DIOCGETSTATUS:{struct pf_status *s=p;native_pass++;s->running=1;s->hostid=is("native-drift")&&native_pass==2?9:8;s->reass=1;memset(s->pf_chksum,0x4c,16);s->counters[0]=calls;return 0;}
 case DIOCGETRULESETS:((struct pfioc_ruleset *)p)->nr=0;return 0;
 case DIOCGETQUEUES:((struct pfioc_queue *)p)->nr=is("queue")?1:0;return 0;
 case DIOCGETNSTATELIM:CHECK(((struct pfioc_statelim *)p)->id==1);if(is("named-limit"))return 0;errno=ENOENT;return -1;
 case DIOCGETNSOURCELIM:CHECK(((struct pfioc_sourcelim *)p)->id==1);errno=ESRCH;return -1;
 case DIOCGETLIMIT:{struct pfioc_limit *l=p;CHECK(l->index>=0&&l->index<PF_LIMIT_MAX);l->limit=10000+(is("option-drift")&&native_pass==2?1:0);return 0;}
 case DIOCGETTIMEOUT:((struct pfioc_tm *)p)->seconds=30;return 0;
 case DIOCGETSYNFLWATS:((struct pfioc_synflwats *)p)->hiwat=2500;((struct pfioc_synflwats *)p)->lowat=1250;return 0;
 case DIOCIGETIFACES:{struct pfioc_iface *q=p;CHECK(q->pfiio_esize==sizeof(struct pfi_kif)&&q->pfiio_size==1025);struct pfi_kif *k=q->pfiio_buffer;memset(k,0,2*sizeof(*k));int flip=is("reorder")&&native_pass==2;strcpy(k[flip].pfik_name,"lo0");k[flip].pfik_flags=256;strcpy(k[!flip].pfik_name,"em0");if(is("skip-drift")&&native_pass==2)k[!flip].pfik_flags=256;k[0].packets=calls;q->pfiio_size=2;return 0;}
 case DIOCRGETTABLES:{struct pfioc_table *q=p;CHECK(q->pfrio_esize==sizeof(struct pfr_table)&&q->pfrio_size==129);struct pfr_table *t=q->pfrio_buffer;memset(t,0,2*sizeof(*t));int flip=is("reorder")&&native_pass==2;strcpy(t[flip].pfrt_name,"arx_a");strcpy(t[!flip].pfrt_name,"arx_b");t[0].pfrt_flags=t[1].pfrt_flags=is("nonconst")?0:PFR_TFLAG_CONST;q->pfrio_size=2;return 0;}
 case DIOCRGETADDRS:{struct pfioc_table *q=p;CHECK(q->pfrio_esize==sizeof(struct pfr_addr)&&q->pfrio_size==65537&&!q->pfrio_table.pfrt_flags&&!q->pfrio_table.pfrt_anchor[0]);struct pfr_addr *a=q->pfrio_buffer;memset(a,0,sizeof(*a));a->pfra_af=AF_INET;a->pfra_net=32;unsigned char *ip=(unsigned char *)&a->pfra_u;ip[0]=192;ip[2]=2;ip[3]=!strcmp(q->pfrio_table.pfrt_name,"arx_a")?1:2;if(is("table-drift")&&native_pass==2)ip[3]++;a->pfra_states=calls;q->pfrio_size=1;return 0;}
 default:CHECK(0);return -1;
 }
}
static size_t socket4(unsigned char *p,unsigned last,int mask)
{struct sockaddr_in a;memset(&a,0,sizeof(a));a.sin_len=sizeof(a);a.sin_family=mask?0:AF_INET;unsigned char *ip=(unsigned char *)&a.sin_addr;ip[0]=mask?255:192;ip[1]=mask?255:0;ip[2]=mask?255:2;ip[3]=mask?0:(unsigned char)last;memcpy(p,&a,sizeof(a));return (sizeof(a)+7U)&~7U;}
static size_t interface(unsigned char *p)
{
 struct if_msghdr h;struct sockaddr_dl d;memset(&h,0,sizeof(h));memset(&d,0,sizeof(d));
 h.ifm_version=RTM_VERSION;h.ifm_type=RTM_IFINFO;h.ifm_hdrlen=sizeof(h);h.ifm_index=2;h.ifm_addrs=RTA_IFP;h.ifm_flags=1;h.ifm_data.ifi_type=6;h.ifm_data.ifi_link_state=1;h.ifm_data.ifi_mtu=is("topology-drift")&&topology_pass==2?1400:1500;h.ifm_data.ifi_rdomain=is("rdomain")?1:0;h.ifm_data.packets=calls;
 d.sdl_len=sizeof(d);d.sdl_family=AF_LINK;d.sdl_index=2;d.sdl_type=6;d.sdl_nlen=3;d.sdl_alen=6;memcpy(d.sdl_data,"em0abcdef",9);
 size_t n=sizeof(h)+sizeof(d);h.ifm_msglen=(uint16_t)n;memcpy(p,&h,sizeof(h));memcpy(p+sizeof(h),&d,sizeof(d));return n;
}
static size_t address(unsigned char *p)
{
 struct ifa_msghdr h;memset(&h,0,sizeof(h));h.ifam_version=RTM_VERSION;h.ifam_type=RTM_NEWADDR;h.ifam_hdrlen=sizeof(h);h.ifam_index=2;h.ifam_addrs=RTA_NETMASK|RTA_IFA;
 size_t n=sizeof(h);n+=socket4(p+n,0,1);n+=socket4(p+n,1,0);n=(n+7U)&~7U;h.ifam_msglen=(uint16_t)n;memcpy(p,&h,sizeof(h));return n;
}
static size_t route(unsigned char *p)
{
 struct rt_msghdr h;memset(&h,0,sizeof(h));h.rtm_version=RTM_VERSION;h.rtm_type=RTM_GET;h.rtm_hdrlen=sizeof(h);h.rtm_index=2;h.rtm_priority=is("route-drift")&&topology_pass==2?9:8;h.rtm_addrs=RTA_DST|RTA_GATEWAY|RTA_NETMASK;h.rtm_flags=3;h.rtm_rmx.rmx_mtu=1500;h.rtm_rmx.rmx_pksent=calls;h.rtm_rmx.rmx_refcnt=calls;
 if(is("neighbor-expiry")||is("neighbor-expiry-class")||is("cloned-expiry")||is("cloned-static")||is("cloned-moved")){
  struct sockaddr_dl gateway={0};
  gateway.sdl_len=sizeof(gateway);gateway.sdl_family=AF_LINK;gateway.sdl_index=2;
  h.rtm_addrs=RTA_DST|RTA_GATEWAY;h.rtm_flags=1|RTF_HOST|RTF_LLINFO|RTF_CACHED;
  if(!strncmp(mode,"cloned-",7))h.rtm_flags=1|RTF_HOST|RTF_LLINFO|RTF_CLONED;
  if(is("cloned-static"))h.rtm_flags|=RTF_STATIC;
  if(is("cloned-moved")&&topology_pass==2)h.rtm_index=3;
  h.rtm_rmx.rmx_expire=is("neighbor-expiry-class")&&topology_pass==2?0:100+topology_pass;
  size_t n=sizeof(h);n+=socket4(p+n,123,0);memcpy(p+n,&gateway,sizeof(gateway));n+=sizeof(gateway);
  h.rtm_msglen=(uint16_t)n;memcpy(p,&h,sizeof(h));return n;
 }
 if(is("static-expiry")){h.rtm_flags|=RTF_STATIC;h.rtm_rmx.rmx_expire=100+topology_pass;}
 size_t n=sizeof(h);n+=socket4(p+n,0,0);n+=socket4(p+n,254,0);n+=socket4(p+n,0,1);h.rtm_msglen=(uint16_t)n;memcpy(p,&h,sizeof(h));if(is("family"))p[sizeof(h)+1]=AF_UNSPEC;return n;
}
int arxctx_sysctl(const int *m,unsigned count,void *out,size_t *length,const void *newp,size_t newlen)
{
 call();CHECK(!newp&&!newlen&&m[0]==CTL_NET&&m[1]==PF_ROUTE&&m[2]==0);
 if(count==6){CHECK(m[4]==NET_RT_TABLE&&m[5]==0&&*length==sizeof(struct rt_tableinfo));memset(out,0,*length);return 0;}
 CHECK(count==7&&m[5]==0&&m[6]==0&&*length==4U*1024U*1024U);unsigned char *p=out;memset(p,0,4096);
 if(m[4]==NET_RT_IFLIST){CHECK(m[3]==AF_UNSPEC);topology_pass++;if(is("truncated")){*length=3;return 0;}size_t n=0;if(is("reorder")&&topology_pass==2){n+=address(p+n);n+=interface(p+n);}else{n+=interface(p+n);n+=address(p+n);}*length=n;return 0;}
 CHECK(m[4]==NET_RT_DUMP);if(m[3]==AF_INET)*length=route(p);else{CHECK(m[3]==AF_INET6);*length=0;}return 0;
}
int arxctx_entropy(void *p,size_t n){call();CHECK(n==32);entropy_calls++;if(entropy_calls==2){errno=EIO;return -1;}memset(p,0x5c,n);return 0;}
int main(int argc,char **argv)
{
 CHECK(argc==2);mode=argv[1];struct arx_guardian_install_context out;unsigned char zero[sizeof(out)];memset(zero,0,sizeof(zero));memset(&out,0x7c,sizeof(out));
#ifdef ARX_CONTEXT_HOST_REFUSAL
 CHECK(arx_guardian_install_context_capture(44,51,4,&out)==-1&&!memcmp(&out,zero,sizeof(out))&&calls==0);
 unsigned char e[32];memset(e,1,32);CHECK(arx_guardian_install_entropy(e)==-1&&!memcmp(e,zero,32)&&calls==0);
#else
 if(is("entropy")){unsigned char e[32];CHECK(!arx_guardian_install_entropy(e)&&e[0]==0x5c);memset(e,1,32);CHECK(arx_guardian_install_entropy(e)==-1&&!memcmp(e,zero,32));}
 else{int rc=arx_guardian_install_context_capture(44,51,4,&out);if(is("stable")||is("reorder")||is("counters")||is("neighbor-expiry")||is("cloned-expiry"))CHECK(!rc&&memcmp(&out,zero,sizeof(out))&&eof_calls==3&&native_pass==2&&topology_pass==2);else CHECK(rc==-1&&!memcmp(&out,zero,sizeof(out)));}
#endif
 puts("PASS");return 0;
}
