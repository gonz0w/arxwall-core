/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_CONTEXT_TEST_OPS_H
#define ARX_CONTEXT_TEST_OPS_H
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* Selected intercepted field views, NOT native8.0 layout/enum/crypto proof. Every
 * subject identity/PF/sysctl/entropy/hash operation is compile-time intercepted. */
#define CTL_NET 4
#undef PF_ROUTE
#define PF_ROUTE 17
#undef NET_RT_TABLE
#define NET_RT_TABLE 1
#undef NET_RT_IFLIST
#define NET_RT_IFLIST 2
#undef NET_RT_DUMP
#define NET_RT_DUMP 3
#ifndef AF_LINK
#define AF_LINK 18
#endif
#define RTM_VERSION 5
#define RTM_IFINFO 14
#define RTM_NEWADDR 12
#define RTM_GET 4
#define RTF_HOST 0x4
#define RTF_LLINFO 0x400
#define RTF_STATIC 0x800
#define RTF_CLONED 0x10000
#define RTF_CACHED 0x20000
#define RTAX_DST 0
#define RTAX_GATEWAY 1
#define RTAX_NETMASK 2
#define RTAX_IFP 4
#define RTAX_IFA 5
#define RTAX_BRD 7
#define RTAX_MAX 15
#define RTA_DST (1U<<RTAX_DST)
#define RTA_GATEWAY (1U<<RTAX_GATEWAY)
#define RTA_NETMASK (1U<<RTAX_NETMASK)
#define RTA_IFP (1U<<RTAX_IFP)
#define RTA_IFA (1U<<RTAX_IFA)
#define RTA_BRD (1U<<RTAX_BRD)
#define PF_LIMIT_MAX 7
#define PFTM_MAX 20
#define PFR_TFLAG_CONST 2
#define PFR_TFLAG_ALLMASK 127
#define PFRKE_PLAIN 0
enum {DIOCGETRULE=1,DIOCGETSTATUS,DIOCGETRULESETS,DIOCGETQUEUES,DIOCGETNSTATELIM,
 DIOCGETNSOURCELIM,DIOCGETLIMIT,DIOCGETTIMEOUT,DIOCGETSYNFLWATS,DIOCIGETIFACES,
 DIOCRGETTABLES,DIOCRGETADDRS};
struct pfioc_rule {uint32_t ticket,nr;};
struct pf_status {uint64_t counters[2];uint32_t running,debug,hostid,reass;unsigned char syncookies_mode;char ifname[16];unsigned char pf_chksum[16];};
struct pfioc_ruleset {uint32_t nr;};
struct pfioc_queue {uint32_t nr;};
struct pfioc_statelim {uint32_t id;};
struct pfioc_sourcelim {uint32_t id;};
struct pfioc_limit {int index;unsigned limit;};
struct pfioc_tm {int timeout,seconds;};
struct pfioc_synflwats {uint32_t hiwat,lowat;};
struct pfi_kif {char pfik_name[16];uint64_t packets;int pfik_flags,pfik_flags_new;};
struct pfioc_iface {int pfiio_esize,pfiio_size;void *pfiio_buffer;};
struct pfr_table {char pfrt_name[32],pfrt_anchor[1024];uint32_t pfrt_flags;};
struct pfr_addr {union{struct in_addr ip4;struct in6_addr ip6;}pfra_u;char pfra_ifname[16];unsigned pfra_states;uint16_t pfra_weight;unsigned char pfra_af,pfra_net,pfra_not,pfra_type;};
struct pfioc_table {struct pfr_table pfrio_table;int pfrio_esize,pfrio_size;void *pfrio_buffer;};
struct rt_tableinfo {uint16_t rti_tableid,rti_domainid;};
struct ctx_test_ifdata {unsigned char ifi_type,ifi_link_state;uint32_t ifi_mtu,ifi_metric,ifi_rdomain;uint64_t packets;};
struct ctx_test_ifmsg {uint16_t ifm_msglen;unsigned char ifm_version,ifm_type;uint16_t ifm_hdrlen,ifm_index,ifm_tableid;unsigned char pad[2];int ifm_addrs,ifm_flags,ifm_xflags;struct ctx_test_ifdata ifm_data;};
struct ctx_test_ifaddr {uint16_t ifam_msglen;unsigned char ifam_version,ifam_type;uint16_t ifam_hdrlen,ifam_index,ifam_tableid;unsigned char pad[2];int ifam_addrs,ifam_flags,ifam_metric;};
struct ctx_test_metrics {uint64_t rmx_pksent;int64_t rmx_expire;unsigned rmx_locks,rmx_mtu,rmx_refcnt;};
struct ctx_test_route {uint16_t rtm_msglen;unsigned char rtm_version,rtm_type;uint16_t rtm_hdrlen,rtm_index,rtm_tableid;unsigned char rtm_priority,rtm_mpls;int rtm_addrs,rtm_flags,rtm_errno;struct ctx_test_metrics rtm_rmx;};
struct ctx_test_link {unsigned char sdl_len,sdl_family;uint16_t sdl_index;unsigned char sdl_type,sdl_nlen,sdl_alen,sdl_slen;char sdl_data[24];};
#define if_msghdr ctx_test_ifmsg
#define ifa_msghdr ctx_test_ifaddr
#define rt_msghdr ctx_test_route
#define sockaddr_dl ctx_test_link
/* Deterministic streaming shim tests canonical field inclusion/order only.
 * Production uses base SHA256; no crypto/native hash qualification is claimed. */
typedef struct {uint64_t value;} SHA2_CTX;
void arxctx_init(SHA2_CTX *);void arxctx_update(SHA2_CTX *,const unsigned char *,size_t);void arxctx_final(unsigned char [32],SHA2_CTX *);
uid_t arxctx_getuid(void);uid_t arxctx_geteuid(void);gid_t arxctx_getgid(void);gid_t arxctx_getegid(void);
int arxctx_uname(struct utsname *);int arxctx_ioctl(int,unsigned long,...);
int arxctx_sysctl(const int *,unsigned,void *,size_t *,const void *,size_t);
int arxctx_entropy(void *,size_t);
#define SHA256Init arxctx_init
#define SHA256Update arxctx_update
#define SHA256Final arxctx_final
#define getuid arxctx_getuid
#define geteuid arxctx_geteuid
#define getgid arxctx_getgid
#define getegid arxctx_getegid
#define uname arxctx_uname
#define ioctl arxctx_ioctl
#define sysctl arxctx_sysctl
#define getentropy arxctx_entropy
#endif
