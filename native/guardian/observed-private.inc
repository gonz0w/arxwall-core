/* SPDX-License-Identifier: BSD-3-Clause */
/* Included only by the actual target context translation unit. Reuse its
 * existing4MiB kernel buffer/2MiB hash scratch after each hash is complete. */
#include "run.h"
#include "admission.h"
#include "preapply.h"
#include <sys/file.h>
#include <arpa/inet.h>
#include <netinet/tcp_fsm.h>
#include <stdarg.h>
#include <stdio.h>
#define OBS_MAX 65536U
struct obs_if {char name[16];uint32_t index,flags,xflags,mtu;};
struct obs_addr {uint32_t index;char prefix[64];};
struct obs_route {uint32_t index,flags,priority;uint64_t expires,mtu;char prefix[64],gateway[48];};
struct obs_listener {uint32_t protocol,port;char address[48];};
struct obs_store {size_t ni,na,nr,nl;struct obs_if interfaces[128];struct obs_addr addresses[1024];struct obs_route routes[4096];struct obs_listener listeners[128];};
_Static_assert(sizeof(struct obs_store)+OBS_MAX<=sizeof(ctx_rows),"typed observations reuse existing hash scratch");
static unsigned char obs_first[OBS_MAX];
_Static_assert(sizeof(ctx_buffer)+sizeof(ctx_rows)+sizeof(ctx_tables)+sizeof(obs_first)<8U*1024U*1024U,"context static workspace ceiling unchanged");
struct obs_json {unsigned char *bytes;size_t at;int failed;};
static void obs_write(struct obs_json *o,const char *format,...)
{if(o->failed)return;va_list a;va_start(a,format);int n=vsnprintf((char *)o->bytes+o->at,OBS_MAX-o->at,format,a);va_end(a);if(n<0||(size_t)n>=OBS_MAX-o->at)o->failed=1;else o->at+=(size_t)n;}
static int obs_supported(void)
{struct utsname h;return arx_guardian_installed_admission()||arx_guardian_boot_admission()||getuid()||geteuid()||getgid()||getegid()||uname(&h)||strcmp(h.sysname,"OpenBSD")||strcmp(h.release,"8.0")||strcmp(h.machine,"amd64")?-1:0;}
static int obs_parts(const unsigned char *p,size_t n,unsigned bits,const unsigned char *a[RTAX_MAX],size_t z[RTAX_MAX])
{
 memset(a,0,RTAX_MAX*sizeof(*a));memset(z,0,RTAX_MAX*sizeof(*z));
 for(unsigned i=0;i<RTAX_MAX;i++)if(bits&(1U<<i)){
  if(n<sizeof(long))return -1;size_t len=p[0],step=len?(len+sizeof(long)-1)&~(sizeof(long)-1):sizeof(long);
  if(step>n||len>n)return -1;a[i]=p;z[i]=len;p+=step;n-=step;
 }
 if(n>=sizeof(long))return -1;while(n--)if(*p++)return -1;return 0;
}
static int obs_ip(const unsigned char *p,size_t n,int family,uint32_t index,unsigned char out[16],int mask)
{
 size_t offset=family==AF_INET?offsetof(struct sockaddr_in,sin_addr):offsetof(struct sockaddr_in6,sin6_addr),width=family==AF_INET?4:16;
 memset(out,0,16);if(!p)return mask?0:-1;
 if(mask){if(n>(family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6))||(n>=2&&p[1]!=0&&p[1]!=family))return -1;if(n>offset){size_t copy=n-offset;if(copy>width)copy=width;memcpy(out,p+offset,copy);}return 0;}
 if(n!=(family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6))||p[1]!=family)return -1;
 memcpy(out,p+offset,width);
 if(family==AF_INET6){struct sockaddr_in6 s;memcpy(&s,p,sizeof(s));
  if(s.sin6_flowinfo||s.sin6_port)return -1;
  if(out[0]==0xfe&&(out[1]&0xc0)==0x80){uint32_t embedded=((uint32_t)out[2]<<8)|out[3];if((embedded&&embedded!=index)||(s.sin6_scope_id&&s.sin6_scope_id!=index))return -1;out[2]=out[3]=0;}
  else if(s.sin6_scope_id)return -1;
 }else{struct sockaddr_in s;memcpy(&s,p,sizeof(s));if(s.sin_port)return -1;}
 return 0;
}
static int obs_prefix(const unsigned char *a,size_t an,const unsigned char *m,size_t mn,int family,uint32_t index,int host,int network,char out[64])
{
 unsigned char ip[16],mask[16];char text[48];unsigned bits=0,width=family==AF_INET?32:128;int zero=0;
 if(obs_ip(a,an,family,index,ip,0)||obs_ip(m,mn,family,index,mask,1))return -1;
 if(host)bits=width;else for(unsigned i=0;i<width;i++){int set=(mask[i/8]>>(7-i%8))&1;if(set&&zero)return -1;if(set)bits++;else zero=1;}
 if(network)for(unsigned i=bits;i<width;i++)if((ip[i/8]>>(7-i%8))&1)return -1;
 if(!inet_ntop(family,ip,text,sizeof(text)))return -1;
 int n=snprintf(out,64,"%s/%u",text,bits);return n<0||n>=64?-1:0;
}
static const char *obs_name(const struct obs_store *s,uint32_t index)
{for(size_t i=0;i<s->ni;i++)if(s->interfaces[i].index==index)return s->interfaces[i].name;return NULL;}
static int obs_compare_if(const void *a,const void *b){return memcmp(a,b,sizeof(struct obs_if));}
static int obs_compare_addr(const void *a,const void *b){return memcmp(a,b,sizeof(struct obs_addr));}
static int obs_compare_route(const void *a,const void *b){return memcmp(a,b,sizeof(struct obs_route));}
static int obs_compare_listener(const void *a,const void *b){return memcmp(a,b,sizeof(struct obs_listener));}
static int observed_review_socket(struct arx_guardian_install_owner *owner,uint64_t *identity)
{
 int fd;*identity=0;
 if(arx_guardian_preapply_observed_listener(owner,&fd))return -1;
 if(fd<0)return 0;
 int mib[]={CTL_KERN,KERN_FILE,KERN_FILE_BYPID,getpid(),sizeof(struct kinfo_file),
  (int)(sizeof(ctx_buffer.bytes)/sizeof(struct kinfo_file))};
 size_t length=sizeof(ctx_buffer.bytes);
 if(sysctl(mib,6,ctx_buffer.bytes,&length,NULL,0)||length>sizeof(ctx_buffer.bytes)||
  length%sizeof(struct kinfo_file))return -1;
 for(size_t at=0;at<length;at+=sizeof(struct kinfo_file)){
  struct kinfo_file k;memcpy(&k,ctx_buffer.bytes+at,sizeof(k));
  if(k.fd_fd!=fd)continue;
  if(*identity||k.p_pid!=(unsigned)getpid()||k.f_type!=DTYPE_SOCKET||!k.so_pcb||k.so_pcb==UINT64_MAX||
   (k.so_family!=AF_INET&&k.so_family!=AF_INET6)||k.so_type!=SOCK_STREAM||
   k.so_protocol!=IPPROTO_TCP||k.t_state!=TCPS_LISTEN)return -1;
  /* BYFILE synthesizes INET rows from PCB tables without a file object.
   * The PCB identity is present in both views. The retained FD keeps it live. */
  *identity=k.so_pcb;
 }
 return *identity?0:-1;
}
static int obs_build(struct arx_guardian_install_owner *owner,unsigned char *out,size_t *amount)
{
 struct obs_store *s=(void *)ctx_rows;memset(s,0,sizeof(*s));size_t length=sizeof(ctx_buffer.bytes);int mib[7]={CTL_NET,PF_ROUTE,0,AF_UNSPEC,NET_RT_IFLIST,0,0};
 if(sysctl(mib,7,ctx_buffer.bytes,&length,NULL,0)||length>sizeof(ctx_buffer.bytes))return -1;
 for(size_t at=0;at<length;){unsigned char *p=ctx_buffer.bytes+at;uint16_t size,header;const unsigned char *a[RTAX_MAX];size_t z[RTAX_MAX];
  if(length-at<8)return -1;memcpy(&size,p,2);memcpy(&header,p+4,2);if(size<8||size>length-at||header>size||p[2]!=RTM_VERSION)return -1;
  if(p[3]==RTM_IFINFO){struct if_msghdr m;struct sockaddr_dl dl;
   if(header!=sizeof(m)||s->ni==128)return -1;memcpy(&m,p,sizeof(m));
   if(!m.ifm_index||m.ifm_tableid||m.ifm_data.ifi_rdomain||m.ifm_addrs!=RTA_IFP||obs_parts(p+header,size-header,(unsigned)m.ifm_addrs,a,z))return -1;
   if(!a[RTAX_IFP]||z[RTAX_IFP]<offsetof(struct sockaddr_dl,sdl_data)||z[RTAX_IFP]>sizeof(dl))return -1;
   memset(&dl,0,sizeof(dl));memcpy(&dl,a[RTAX_IFP],z[RTAX_IFP]);
   if(dl.sdl_family!=AF_LINK||dl.sdl_index!=m.ifm_index||!dl.sdl_nlen||dl.sdl_nlen>=16||offsetof(struct sockaddr_dl,sdl_data)+dl.sdl_nlen+dl.sdl_alen+dl.sdl_slen>z[RTAX_IFP])return -1;
   struct obs_if *i=&s->interfaces[s->ni];memcpy(i->name,dl.sdl_data,dl.sdl_nlen);
   for(unsigned j=0;j<dl.sdl_nlen;j++){unsigned char c=(unsigned char)i->name[j];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-'||c=='.'))return -1;}
   if(obs_name(s,m.ifm_index)||arx_guardian_run_observation_flags(owner,i->name,&i->xflags))return -1;
   i->index=m.ifm_index;i->flags=(uint32_t)m.ifm_flags;i->mtu=m.ifm_data.ifi_mtu;s->ni++;
  }else if(p[3]==RTM_NEWADDR){struct ifa_msghdr m;
   if(header!=sizeof(m)||s->na==1024)return -1;memcpy(&m,p,sizeof(m));
   if(!m.ifam_index||m.ifam_tableid||((unsigned)m.ifam_addrs&~(RTA_IFA|RTA_NETMASK|RTA_BRD))||!(m.ifam_addrs&RTA_IFA)||obs_parts(p+header,size-header,(unsigned)m.ifam_addrs,a,z)||!a[RTAX_IFA]||z[RTAX_IFA]<2)return -1;
   int family=a[RTAX_IFA][1];if((family!=AF_INET&&family!=AF_INET6)||!obs_name(s,m.ifam_index))return -1;
   struct obs_addr *d=&s->addresses[s->na];d->index=m.ifam_index;
   if(obs_prefix(a[RTAX_IFA],z[RTAX_IFA],a[RTAX_NETMASK],z[RTAX_NETMASK],family,m.ifam_index,0,0,d->prefix))return -1;s->na++;
  }else return -1;at+=size;
 }
 if(!s->ni)return -1;
 for(unsigned pass=0;pass<2;pass++){int family=pass?AF_INET6:AF_INET;int r_mib[7]={CTL_NET,PF_ROUTE,0,family,NET_RT_DUMP,0,0};length=sizeof(ctx_buffer.bytes);
  if(sysctl(r_mib,7,ctx_buffer.bytes,&length,NULL,0)||length>sizeof(ctx_buffer.bytes))return -1;
  for(size_t at=0;at<length;){struct rt_msghdr m;const unsigned char *a[RTAX_MAX];size_t z[RTAX_MAX];
   if(length-at<sizeof(m)||s->nr==4096)return -1;memcpy(&m,ctx_buffer.bytes+at,sizeof(m));
   if(m.rtm_hdrlen!=sizeof(m)||m.rtm_msglen<sizeof(m)||m.rtm_msglen>length-at||m.rtm_version!=RTM_VERSION||m.rtm_type!=RTM_GET||m.rtm_tableid||m.rtm_errno||m.rtm_mpls||m.rtm_rmx.rmx_expire<0||!obs_name(s,m.rtm_index)||
    !(m.rtm_addrs&RTA_DST)||((unsigned)m.rtm_addrs&~(RTA_DST|RTA_GATEWAY|RTA_NETMASK|RTA_IFP|RTA_IFA))||obs_parts(ctx_buffer.bytes+at+sizeof(m),m.rtm_msglen-sizeof(m),(unsigned)m.rtm_addrs,a,z))return -1;
   struct obs_route *r=&s->routes[s->nr];r->index=m.rtm_index;r->flags=(uint32_t)m.rtm_flags;r->priority=m.rtm_priority;r->mtu=m.rtm_rmx.rmx_mtu;r->expires=ctx_route_expiry(&m);
   if(obs_prefix(a[RTAX_DST],z[RTAX_DST],a[RTAX_NETMASK],z[RTAX_NETMASK],family,m.rtm_index,(m.rtm_flags&RTF_HOST)!=0,1,r->prefix))return -1;
   if(a[RTAX_GATEWAY]){if(z[RTAX_GATEWAY]<2)return -1;int af=a[RTAX_GATEWAY][1];if(af==AF_INET||af==AF_INET6){unsigned char ip[16];if(af!=family||obs_ip(a[RTAX_GATEWAY],z[RTAX_GATEWAY],af,m.rtm_index,ip,0)||!inet_ntop(af,ip,r->gateway,sizeof(r->gateway)))return -1;}else if(af!=AF_LINK)return -1;}
   s->nr++;at+=m.rtm_msglen;
  }
 }
 uint64_t review_socket;int saw_review=0;
 if(observed_review_socket(owner,&review_socket))return -1;
 int f_mib[6]={CTL_KERN,KERN_FILE,KERN_FILE_BYFILE,DTYPE_SOCKET,sizeof(struct kinfo_file),(int)(sizeof(ctx_buffer.bytes)/sizeof(struct kinfo_file))};length=sizeof(ctx_buffer.bytes);
 if(sysctl(f_mib,6,ctx_buffer.bytes,&length,NULL,0)||length>sizeof(ctx_buffer.bytes)||length%sizeof(struct kinfo_file))return -1;
 for(size_t at=0;at<length;at+=sizeof(struct kinfo_file)){struct kinfo_file k;memcpy(&k,ctx_buffer.bytes+at,sizeof(k));
  if(k.f_type!=DTYPE_SOCKET)return -1;if(k.so_family!=AF_INET&&k.so_family!=AF_INET6)continue;
  if(k.so_protocol!=IPPROTO_TCP&&k.so_protocol!=IPPROTO_UDP)continue;
  if((k.so_protocol==IPPROTO_TCP&&k.so_type!=SOCK_STREAM)||(k.so_protocol==IPPROTO_UDP&&k.so_type!=SOCK_DGRAM)||k.inp_lport>65535U||k.inp_rtableid)return -1;
  if(!k.inp_lport||(k.so_protocol==IPPROTO_TCP&&k.t_state!=TCPS_LISTEN))continue;
  /* Exclude only the same kernel socket retained by the review owner, never
   * another process or an endpoint that merely has the same address. */
  if(review_socket&&k.so_pcb==review_socket){if(saw_review++)return -1;continue;}
  if(s->nl==128)return -1;struct obs_listener *l=&s->listeners[s->nl];l->protocol=k.so_protocol;l->port=ntohs((uint16_t)k.inp_lport);
  const unsigned char *ip=(const unsigned char *)k.inp_laddru;
  /* No interface/scope is exported by this PCB tuple. Do not relabel a
   * scope-qualified link-local/multicast endpoint as an unscoped address. */
  if(k.so_family==AF_INET6&&((ip[0]==0xfe&&(ip[1]&0xc0)==0x80)||ip[0]==0xff))return -1;
  if(!inet_ntop((int)k.so_family,k.inp_laddru,l->address,sizeof(l->address)))return -1;s->nl++;
 }
 if(review_socket&&!saw_review)return -1;
 memset(ctx_buffer.bytes,0,sizeof(ctx_buffer.bytes));/* Never serialize raw pointers/credentials. */
 qsort(s->interfaces,s->ni,sizeof(*s->interfaces),obs_compare_if);qsort(s->addresses,s->na,sizeof(*s->addresses),obs_compare_addr);
 qsort(s->routes,s->nr,sizeof(*s->routes),obs_compare_route);qsort(s->listeners,s->nl,sizeof(*s->listeners),obs_compare_listener);
 struct obs_json b={out,0,0};obs_write(&b,"{\"version\":1,\"profile\":\"observed-openbsd80-static-v1\",\"routing_domain\":0,\"interfaces\":[");
 for(size_t i=0;i<s->ni;i++){struct obs_if *f=&s->interfaces[i];obs_write(&b,"%s{\"name\":\"%s\",\"index\":%u,\"flags\":%u,\"xflags\":%u,\"mtu\":%u,\"addresses\":[",i?",":"",f->name,f->index,f->flags,f->xflags,f->mtu);int comma=0;for(size_t j=0;j<s->na;j++)if(s->addresses[j].index==f->index){obs_write(&b,"%s\"%s\"",comma?",":"",s->addresses[j].prefix);comma=1;}obs_write(&b,"]}");}
 obs_write(&b,"],\"routes\":[");for(size_t i=0;i<s->nr;i++){struct obs_route *r=&s->routes[i];obs_write(&b,"%s{\"prefix\":\"%s\",\"interface\":\"%s\",\"flags\":%u,\"priority\":%u,\"gateway\":\"%s\",\"expires\":%llu,\"mtu\":%llu}",i?",":"",r->prefix,obs_name(s,r->index),r->flags,r->priority,r->gateway,(unsigned long long)r->expires,(unsigned long long)r->mtu);}
 obs_write(&b,"],\"listeners\":[");for(size_t i=0;i<s->nl;i++){struct obs_listener *l=&s->listeners[i];obs_write(&b,"%s{\"address\":\"%s\",\"protocol\":\"%s\",\"port\":%u}",i?",":"",l->address,l->protocol==IPPROTO_TCP?"tcp":"udp",l->port);}
 obs_write(&b,"]}");if(b.failed)return -1;*amount=b.at;return 0;
}
static int obs_one(struct arx_guardian_install_owner *o,int fd,uint32_t ticket,uint32_t count,unsigned char *bytes,size_t *n,struct arx_guardian_install_context *out)
{
 unsigned char topology[32];SHA2_CTX h;
 if(ctx_native(fd,ticket,count,out->native)||ctx_topology(topology)||obs_build(o,bytes,n))return -1;
 static const unsigned char domain[]="ARX-OBSERVED-CONTEXT-1\n";
 SHA256Init(&h);SHA256Update(&h,domain,sizeof(domain)-1);SHA256Update(&h,topology,32);SHA256Update(&h,bytes,*n);SHA256Final(out->topology,&h);return 0;
}
int arx_guardian_install_observed_capture(struct arx_guardian_install_owner *owner,int fd,uint32_t ticket,uint32_t count,unsigned char *snapshot,size_t cap,size_t *length,struct arx_guardian_install_context *out)
{
 struct arx_guardian_install_context a,b;size_t na=0,nb=0;int result=-1;
 if(length)*length=0;if(out)memset(out,0,sizeof(*out));
 if(snapshot&&cap==OBS_MAX)memset(snapshot,0,OBS_MAX);
 if(!owner||!out||ctx_busy||obs_supported()||fd<3||!ticket||!count||count>4096||(snapshot&&cap!=OBS_MAX)||(!snapshot&&cap))return -1;
 ctx_busy=1;
 /* The first snapshot stays independent; the second uses the free tail of
  * existing row scratch, disjoint from the fixed typed store at its front. */
 unsigned char *first=snapshot?snapshot:obs_first,*second=(unsigned char *)ctx_rows+sizeof(ctx_rows)-OBS_MAX;
 if(!ctx_eof(fd,ticket,count)&&!obs_one(owner,fd,ticket,count,first,&na,&a)&&!ctx_eof(fd,ticket,count)&&
  !obs_one(owner,fd,ticket,count,second,&nb,&b)&&!ctx_eof(fd,ticket,count)&&na==nb&&!memcmp(first,second,na)&&!memcmp(&a,&b,sizeof(a))){*out=a;if(length)*length=na;result=0;}
 if(result&&snapshot)memset(snapshot,0,OBS_MAX);ctx_busy=0;return result;
}
