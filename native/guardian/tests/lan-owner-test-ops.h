/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_LAN_OWNER_TEST_OPS_H
#define ARX_LAN_OWNER_TEST_OPS_H
#ifndef ARX_LAN_OWNER_TEST
#error "test-only complete OS effect interception"
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0x10000
#endif
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 0x20000
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x400
#endif
typedef struct { size_t used; } SHA2_CTX;
void arxlo_sha_init(SHA2_CTX *);
void arxlo_sha_update(SHA2_CTX *,const void *,size_t);
void arxlo_sha_final(unsigned char *,SHA2_CTX *);
int arxlo_entropy(void *,size_t);
int arxlo_pair(int,int,int,int[2]);
ssize_t arxlo_send(int,const void *,size_t,int);
ssize_t arxlo_recv(int,void *,size_t,int);
#define SHA256Init arxlo_sha_init
#define SHA256Update arxlo_sha_update
#define SHA256Final arxlo_sha_final
#define getentropy arxlo_entropy
#define socketpair arxlo_pair
#define send arxlo_send
#define recv arxlo_recv
#endif
