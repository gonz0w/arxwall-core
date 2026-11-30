/* SPDX-License-Identifier: BSD-3-Clause */
#include "commission-v2.h"
#include "admission.h"
#include "initial.h"
#include "records-private.h"
#include "store-v2.h"
#include <stdint.h>
#include <string.h>

enum { BASELINE,INPUT,VERIFIER,ENROLLMENT,FORMAT,MANIFEST,CURRENT };
enum { GENERATIONS,CONFIRMATIONS,BOOT };
static const enum arx_v2_leaf leaves[]={ARXV2_INITIAL,ARXV2_INITIAL_INPUT,ARXV2_VERIFIER,
 ARXV2_ENROLLMENT,ARXV2_FORMAT,ARXV2_MANIFEST,ARXV2_CURRENT};
static int nz(const unsigned char *b,size_t n)
{unsigned char any=0;for(size_t i=0;i<n;i++)any|=b[i];return any!=0;}
static uint32_t u32(const unsigned char *b)
{return ((uint32_t)b[0]<<24)|((uint32_t)b[1]<<16)|((uint32_t)b[2]<<8)|b[3];}
static void put64(unsigned char *b,uint64_t n)
{for(unsigned i=0;i<8;i++)b[7-i]=(unsigned char)(n>>(8*i));}
static int hash(const unsigned char *b,size_t n,unsigned char out[32])
{return arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH,b,n,out);}
static void hex(const unsigned char id[32],char out[65])
{static const char h[]="0123456789abcdef";for(unsigned i=0;i<32;i++){out[2*i]=h[id[i]>>4];out[2*i+1]=h[id[i]&15];}out[64]=0;}
static int times(const struct arx_guardian_store_metadata *m)
{return m->mtime_nanoseconds>=0&&m->mtime_nanoseconds<1000000000&&m->ctime_nanoseconds>=0&&m->ctime_nanoseconds<1000000000;}
static int identity(const struct arx_guardian_store_metadata *a,const struct arx_guardian_store_metadata *b)
{return a->kind==b->kind&&a->owner==b->owner&&a->group==b->group&&a->mode==b->mode&&a->device==b->device&&a->inode==b->inode;}
static int same(const struct arx_guardian_store_metadata *a,const struct arx_guardian_store_metadata *b)
{return identity(a,b)&&a->links==b->links&&a->size==b->size&&a->mtime_seconds==b->mtime_seconds&&a->mtime_nanoseconds==b->mtime_nanoseconds&&a->ctime_seconds==b->ctime_seconds&&a->ctime_nanoseconds==b->ctime_nanoseconds;}
static int dir(const struct arx_guardian_store_metadata *m,uint64_t device)
{return m->kind==ARX_GUARDIAN_STORE_DIRECTORY&&!m->owner&&!m->group&&m->mode==0700&&m->links&&m->device==device&&times(m);}
static int file(const struct arx_guardian_store_metadata *m,size_t n,uint64_t device)
{return m->kind==ARX_GUARDIAN_STORE_REGULAR&&!m->owner&&!m->group&&m->mode==0600&&m->links==1&&m->size==n&&m->device==device&&times(m);}
int arx_guardian_v2_commission_available(const struct arx_guardian_v2_commission_owner *o)
{
 if(!o||o->phase!=ARX_GUARDIAN_V2_COMMISSION_NEW||o->directory.phase!=ARX_GUARDIAN_STORE_NEW)return -1;
 for(unsigned i=0;i<4;i++)if(o->directory.descriptors[i]!=-1)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_FILES;i++) {
  const struct arx_guardian_v2_commission_file *f=&o->files[i];
  if(f->writer!=-1||f->reader!=-1||f->writer_close_attempted||f->reader_close_attempted||f->writer_closed||f->reader_closed)return -1;
 }
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES;i++)if(o->directories[i].fd!=-1||o->directories[i].close_attempted||o->directories[i].closed)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_SCANS;i++)if(o->scans[i].fd!=-1||o->scans[i].directory||o->scans[i].close_attempted)return -1;
 return 0;
}
int arx_guardian_v2_commission_retired(const struct arx_guardian_v2_commission_owner *o)
{
 if(!o)return -1;
 for(unsigned i=0;i<4;i++)if(o->directory.descriptors[i]>=0)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_FILES;i++) {
  const struct arx_guardian_v2_commission_file *f=&o->files[i];
  if((f->writer>=0&&(!f->writer_close_attempted||!f->writer_closed))||
   (f->reader>=0&&(!f->reader_close_attempted||!f->reader_closed)))return -1;
 }
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES;i++)if(o->directories[i].fd>=0&&(!o->directories[i].close_attempted||!o->directories[i].closed))return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_SCANS;i++)if(o->scans[i].fd>=0||o->scans[i].directory)return -1;
 return 0;
}
static int close_ref(int fd,unsigned char *attempted,unsigned char *closed)
{
 if(fd<0)return 0;
 if(*attempted)return *closed?0:-1;
 *attempted=1;if(arx_guardian_store_close(fd))return -1;*closed=1;return 0;
}
static int close_scan(struct arx_v2_scan *s)
{
 if(s->fd<0&&!s->directory)return 0;
 if(s->close_attempted)return -1;
 return arx_v2_os_scan_close(s);
}
static int release(struct arx_guardian_v2_commission_owner *o)
{
 int result=0;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_FILES;i++) {
  struct arx_guardian_v2_commission_file *f=&o->files[i];
  if(close_ref(f->reader,&f->reader_close_attempted,&f->reader_closed))result=-1;
  if(close_ref(f->writer,&f->writer_close_attempted,&f->writer_closed))result=-1;
 }
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_SCANS;i++)if(close_scan(&o->scans[i]))result=-1;
 for(unsigned i=ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES;i>0;i--) {
  struct arx_guardian_v2_commission_directory *d=&o->directories[i-1];
  if(close_ref(d->fd,&d->close_attempted,&d->closed))result=-1;
 }
 /* Keep original root association while ANY original child reference is unknown. */
 if(!result&&o->directory.phase==ARX_GUARDIAN_STORE_OPEN&&arx_guardian_store_release(&o->directory))result=-1;
 return result||arx_guardian_v2_commission_retired(o)?-1:0;
}
static int current_dir(int fd,const struct arx_guardian_store_metadata *expected)
{struct arx_guardian_store_metadata got;return fd<3||arx_guardian_store_stat(fd,&got)||!same(&got,expected)?-1:0;}
static int appended(int fd,struct arx_guardian_store_metadata *expected,int directory)
{
 struct arx_guardian_store_metadata got;
 if(arx_guardian_store_stat(fd,&got)||!dir(&got,expected->device)||!identity(&got,expected)||
  expected->links>UINT64_MAX-(unsigned)directory||got.links!=expected->links+(unsigned)directory)return -1;
 *expected=got;return 0;
}
static int full_read(int fd,const unsigned char *expected,size_t n)
{
 unsigned char bytes[4096];
 for(size_t at=0;at<n;){size_t count=n-at;if(count>sizeof(bytes))count=sizeof(bytes);
  if(arx_guardian_initial_read(fd,bytes,count,at)!=(ssize_t)count||memcmp(bytes,expected+at,count))return -1;at+=count;}
 return 0;
}
static int place(struct arx_guardian_v2_commission_owner *o,unsigned slot,int parent,
 struct arx_guardian_store_metadata *expected,const unsigned char *bytes,size_t n,struct arx_guardian_store_metadata *written)
{
 struct arx_guardian_v2_commission_file *f=&o->files[slot];struct arx_guardian_store_metadata empty,got;
 if(f->writer!=-1||f->reader!=-1||current_dir(parent,expected))return -1;
 f->writer=slot==MANIFEST?arx_v2_os_leaf(parent,ARXV2_MANIFEST,1):arx_v2_os_initial_leaf(parent,leaves[slot]);
 if(f->writer<3||arx_guardian_store_stat(f->writer,&empty)||!file(&empty,0,expected->device)||
  arx_guardian_initial_write(f->writer,bytes,n)!=(ssize_t)n||arx_guardian_store_stat(f->writer,written)||
  !file(written,n,expected->device)||!identity(&empty,written)||full_read(f->writer,bytes,n)||
  arx_guardian_commit_file_sync(f->writer)||arx_guardian_store_stat(f->writer,&got)||!same(written,&got)||
  close_ref(f->writer,&f->writer_close_attempted,&f->writer_closed)||
  arx_v2_os_leaf_stat(parent,leaves[slot],&got)||!same(written,&got))return -1;
 f->reader=arx_v2_os_leaf(parent,leaves[slot],0);
 if(f->reader<3||arx_guardian_store_stat(f->reader,&got)||!same(written,&got)||full_read(f->reader,bytes,n)||
  arx_guardian_store_stat(f->reader,&got)||!same(written,&got)||arx_v2_os_leaf_stat(parent,leaves[slot],&got)||!same(written,&got)||
  close_ref(f->reader,&f->reader_close_attempted,&f->reader_closed)||arx_guardian_commit_directory_sync(parent)||appended(parent,expected,0))return -1;
 return 0;
}
static int named_directory(struct arx_guardian_v2_commission_owner *o,unsigned slot,const unsigned char *id,
 const struct arx_guardian_store_metadata *expected)
{
 struct arx_guardian_store_metadata got;
 int error=slot==BOOT?arx_v2_os_generation_stat(o->directories[GENERATIONS].fd,id,&got):
  arx_v2_os_area_stat(o->directory.descriptors[3],slot==GENERATIONS?ARXV2_GENERATIONS:ARXV2_CONFIRMATIONS,&got);
 return error||!same(expected,&got)||current_dir(o->directories[slot].fd,expected)?-1:0;
}
static int create_directory(struct arx_guardian_v2_commission_owner *o,unsigned slot,const unsigned char *id,
 int parent,struct arx_guardian_store_metadata *parent_info,struct arx_guardian_store_metadata *info)
{
 struct arx_guardian_v2_commission_directory *d=&o->directories[slot];
 if(d->fd!=-1||current_dir(parent,parent_info))return -1;
 d->fd=slot==BOOT?arx_v2_os_generation(parent,id,1):arx_v2_os_initial_area(parent,slot==GENERATIONS?ARXV2_GENERATIONS:ARXV2_CONFIRMATIONS);
 if(d->fd<3||arx_guardian_store_stat(d->fd,info)||!dir(info,parent_info->device)||
  named_directory(o,slot,id,info)||arx_guardian_commit_directory_sync(d->fd)||current_dir(d->fd,info)||
  arx_guardian_commit_directory_sync(parent)||appended(parent,parent_info,1))return -1;
 return 0;
}
static int scan(struct arx_guardian_v2_commission_owner *o,unsigned number,int fd,int kind,const char *id)
{
 static const char *const names[]={"format.record","enrollment.record","initial.baseline","initial.input",
  "administrator.verifier","generations","confirmations","current.record"};
 struct arx_v2_scan *s=&o->scans[number];char name[65];int r=-1,seen=0;
 if(arx_v2_os_scan(fd,s)||s->fd<3)return -1;
 while((r=arx_v2_os_next(s,name))==1) {
  int bit=0;
  if(kind==1||kind==2){for(unsigned i=0;i<8;i++)if(!strcmp(name,names[i]))bit=1<<(int)i;if(kind==1&&bit==128)bit=0;}
  else if(kind==3&&!strcmp(name,id))bit=1;
  else if(kind==4&&!strcmp(name,"manifest"))bit=1;
  if(!bit||(seen&bit)){r=-1;break;}seen|=bit;
 }
 if(close_scan(s)||r<0||seen!=(kind==1?127:kind==2?255:kind>=3?1:0))return -1;
 return 0;
}
static int input(const unsigned char *instance,const unsigned char *record,const unsigned char *verifier,const unsigned char *baseline,size_t n)
{
 static const char profile[64]="openbsd-7.9-routed-static-publish-v1";
 struct arx_guardian_record head;unsigned char digest[32];
 if(!instance||!record||!verifier||!baseline||!nz(instance,32)||n<24||n>ARX_GUARDIAN_BASELINE_MAX||
  arx_guardian_initial_baseline_size(baseline)!=n||arx_guardian_record_decode(record,0,&head)||
  !arx_guardian_record_initial(&head)||memcmp(head.profile,profile,64)||memcmp(verifier,"ARXAV01\n",8)||
  memcmp(verifier+8,head.epoch,32)||memcmp(verifier+40,head.final_commit,32)||!nz(verifier+72,32)||
  arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,baseline+24,u32(baseline+8),digest)||
  memcmp(digest,head.candidate_revision,32)||hash(baseline,n,digest)||memcmp(digest,head.candidate_bundle,32))return -1;
 return 0;
}
int arx_guardian_v2_commission(struct arx_guardian_v2_commission_owner *o,
 const unsigned char instance[32],const unsigned char record[368],const unsigned char verifier[104],
 const unsigned char *baseline,size_t n)
{
 unsigned char enrollment[512],manifest[1536]={0},selector[160]={0},enrollment_hash[32],generation[32],principal[32];
 struct arx_guardian_store_metadata root,dirs[3],files[7],got;char generation_name[65];int parents[7];
 /* The unavailable original target/compiler issuer is checked BEFORE input or
  * namespace work. Empty storage/valid hashes/NEW memory never supplies it. */
 if(arx_guardian_commission_admission()||arx_guardian_v2_commission_available(o))return -1;
 o->phase=ARX_GUARDIAN_V2_COMMISSION_UNSAFE;
 if(input(instance,record,verifier,baseline,n))goto fail;
 memcpy(enrollment,"ARXEN02\n",8);memcpy(enrollment+8,instance,32);memcpy(enrollment+40,record,368);memcpy(enrollment+408,verifier,104);
 if(hash(enrollment,512,enrollment_hash)||hash(verifier,104,principal))goto fail;
 memcpy(manifest,"ARXBG02\n",8);memcpy(manifest+8,instance,32);memcpy(manifest+40,enrollment_hash,32);
 memcpy(manifest+72,record+8,32);memcpy(manifest+144,principal,32);memcpy(manifest+304,record+176,32);
 memcpy(manifest+336,record+208,32);memcpy(manifest+368,record+336,32);put64(manifest+400,n);put64(manifest+408,n);
 memcpy(manifest+544,record,368);memcpy(manifest+912,record,368);
 if(hash(manifest,1536,generation))goto fail;hex(generation,generation_name);
 memcpy(selector,"ARXCS02\n",8);memcpy(selector+8,enrollment_hash,32);memcpy(selector+40,record+8,32);
 selector[80]='B';memcpy(selector+88,generation,32);memcpy(selector+120,record+336,32);
 if(arx_guardian_store_acquire(&o->directory))goto fail;
 int store=o->directory.descriptors[3];
 if(store<3||arx_guardian_store_stat(store,&root)||!dir(&root,root.device)||scan(o,0,store,0,NULL))goto fail;
 size_t offset=24+(size_t)u32(baseline+8)+u32(baseline+12),pf=u32(baseline+16);
 if(arx_v2_os_space(store,n+pf+512+104+8+1536+160))goto fail;
 for(unsigned i=0;i<7;i++)parents[i]=store;
 if(place(o,BASELINE,store,&root,baseline,n,&files[BASELINE])||
  place(o,INPUT,store,&root,baseline+offset,pf,&files[INPUT])||
  place(o,VERIFIER,store,&root,verifier,104,&files[VERIFIER])||
  place(o,ENROLLMENT,store,&root,enrollment,512,&files[ENROLLMENT])||
  place(o,FORMAT,store,&root,(const unsigned char *)"ARXST02\n",8,&files[FORMAT])||
  create_directory(o,GENERATIONS,generation,store,&root,&dirs[GENERATIONS])||
  create_directory(o,CONFIRMATIONS,generation,store,&root,&dirs[CONFIRMATIONS])||
  create_directory(o,BOOT,generation,o->directories[GENERATIONS].fd,&dirs[GENERATIONS],&dirs[BOOT]))goto fail;
 parents[MANIFEST]=o->directories[BOOT].fd;
 if(place(o,MANIFEST,parents[MANIFEST],&dirs[BOOT],manifest,1536,&files[MANIFEST])||
  arx_guardian_commit_directory_sync(o->directories[GENERATIONS].fd)||
  arx_guardian_commit_directory_sync(store)||scan(o,1,store,1,NULL)||
  scan(o,2,o->directories[CONFIRMATIONS].fd,0,NULL)||
  scan(o,3,o->directories[GENERATIONS].fd,3,generation_name)||scan(o,4,o->directories[BOOT].fd,4,NULL))goto fail;
 for(unsigned i=0;i<6;i++)if(arx_v2_os_leaf_stat(parents[i],leaves[i],&got)||!same(&got,&files[i]))goto fail;
 for(unsigned i=0;i<3;i++)if(named_directory(o,i,generation,&dirs[i]))goto fail;
 if(current_dir(store,&root)||place(o,CURRENT,store,&root,selector,160,&files[CURRENT])||scan(o,5,store,2,NULL))goto fail;
 for(unsigned i=0;i<7;i++)if(arx_v2_os_leaf_stat(parents[i],leaves[i],&got)||!same(&got,&files[i]))goto fail;
 for(unsigned i=0;i<3;i++)if(named_directory(o,i,generation,&dirs[i]))goto fail;
 if(current_dir(store,&root)||release(o))goto fail;
 o->phase=ARX_GUARDIAN_V2_COMMISSION_STORAGE_PREPARED;return 0;
fail:
 (void)release(o);return -1;
}
