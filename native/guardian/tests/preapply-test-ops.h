/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_PREAPPLY_TEST_OPS_H
#define ARX_PREAPPLY_TEST_OPS_H
#if !defined(ARX_PREAPPLY_TEST) || !defined(ARX_VERIFIER_JOB_TEST) || !defined(ARX_LAN_OWNER_TEST)
#error "test-only complete private-owner OS boundary interception"
#endif
#include <sys/types.h>
#include <sys/socket.h>
#include <stdint.h>
#include <stddef.h>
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
typedef struct { unsigned char data[12000];size_t used; } SHA2_CTX;
void arxpa_sha_init(SHA2_CTX *);
void arxpa_sha_update(SHA2_CTX *,const void *,size_t);
void arxpa_sha_final(unsigned char *,SHA2_CTX *);
int arxpa_entropy(void *,size_t);
int arxpa_pair(int,int,int,int[2]);
ssize_t arxpa_send(int,const void *,size_t,int);
ssize_t arxpa_recv(int,void *,size_t,int);
#define SHA256Init arxpa_sha_init
#define SHA256Update arxpa_sha_update
#define SHA256Final arxpa_sha_final
#define getentropy arxpa_entropy
#define socketpair arxpa_pair
#define send arxpa_send
#define recv arxpa_recv
#endif
