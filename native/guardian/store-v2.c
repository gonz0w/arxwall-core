/* SPDX-License-Identifier: BSD-3-Clause */
#include "store-v2.h"
#include "store-v2-platform.h"
#include "records-private.h"
#include "admission.h"
#include "platform.h"
#include "initial.h"
#include <stdlib.h>
#include <string.h>

#define M ARX_GUARDIAN_V2_MANIFEST_BYTES
#define S ARX_GUARDIAN_V2_SELECTOR_BYTES
#define FRAME ARX_GUARDIAN_BASELINE_MAX
enum { V2_NEW, V2_OPEN, V2_UNSAFE, V2_CLOSED };
struct generation {
 unsigned char id[32], bytes[M];
 struct arx_guardian_store_metadata directory;
 uint64_t charge, observed;
 int live, marked, removed;
 struct arx_guardian_v2_material *material;
};
struct confirmation {
 unsigned char job[32],bytes[256],digest[32];int removed,marked;
};
struct arx_guardian_v2_material {
 struct arx_guardian_v2_store *store;
 struct generation *generation;
 unsigned char revision[32],bundle_digest[32];
 int directory, bundle, input, original, close_attempted, closed;
 enum arx_v2_leaf bundle_leaf,input_leaf;
 struct arx_guardian_store_metadata directory_info,bundle_info,input_info;
 size_t size;
};
struct publication {
 unsigned char before[S],after[S];
 int phase;
};
struct arx_guardian_v2_store {
 int attempted,phase,generations,confirmations,lost[16],release_attempted,boot_attempted;unsigned lost_count;
 struct arx_guardian_store_owner *owner;
 struct arx_guardian_store_metadata directory,generations_info,confirmations_info;
 struct arx_v2_scan scan,lost_scans[4];unsigned lost_scans_count;
 unsigned char enrollment[512],enrollment_hash[32],verifier[104],expected[S];
 struct generation *inventory;
 struct confirmation *confirm;
 unsigned count,jobs,confirm_count;
 uint64_t charge,opened,last;
 struct arx_guardian_v2_material *initial;
 struct arx_guardian_v2_pending *active;
 struct arx_guardian_v2_boot *boot;
};
struct arx_guardian_v2_pending {
 struct arx_guardian_v2_store *store;
 struct generation *generation;
 struct arx_guardian_v2_material *previous,*candidate;
 struct arx_guardian_v2_apply_binding binding;
 struct publication publication;
 int attempted,published,terminal_attempted,restart_only;
};
struct arx_guardian_v2_terminal {
 struct arx_guardian_v2_pending *pending;
 struct generation *generation;
 struct publication publication;
};
enum boot_phase { BOOT_UNSAFE, BOOT_SELECTED, BOOT_RECOVERED, BOOT_FINISHED };
struct arx_guardian_v2_boot {
 struct arx_guardian_v2_store *store;
 struct arx_guardian_install_owner *owner;
 struct arx_guardian_v2_selection selected;
 struct arx_guardian_v2_material *material;
 struct arx_guardian_v2_pending *pending;
 const struct arx_guardian_v2_terminal *terminal;
 struct generation *checkpoint;
 struct publication publication;
 enum boot_phase phase;
 int recover_attempted,checkpoint_attempted;
};
static struct arx_guardian_v2_store actual;
static int generation_current(struct arx_guardian_v2_store *,const struct generation *);
static int boot_incomplete(const struct arx_guardian_v2_store *s)
{return s->boot_attempted&&(!s->boot||s->boot->phase!=BOOT_FINISHED);}

static uint64_t u64(const unsigned char *p)
{uint64_t n=0;for(unsigned i=0;i<8;i++)n=(n<<8)|p[i];return n;}
static uint32_t u32(const unsigned char *p)
{return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put64(unsigned char *p,uint64_t n)
{for(unsigned i=0;i<8;i++)p[7-i]=(unsigned char)(n>>(8*i));}
static int nz(const unsigned char *p,size_t n)
{unsigned char v=0;for(size_t i=0;i<n;i++)v|=p[i];return v!=0;}
static int hash(const unsigned char *p,size_t n,unsigned char out[32])
{return arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_BUNDLE_HASH,p,n,out);}
static int identity(const struct arx_guardian_store_metadata *a,const struct arx_guardian_store_metadata *b)
{return a->kind==b->kind&&a->owner==b->owner&&a->group==b->group&&a->mode==b->mode&&a->device==b->device&&a->inode==b->inode&&a->links==b->links;}
static int same(const struct arx_guardian_store_metadata *a,const struct arx_guardian_store_metadata *b)
{return identity(a,b)&&a->size==b->size&&a->mtime_seconds==b->mtime_seconds&&a->mtime_nanoseconds==b->mtime_nanoseconds&&a->ctime_seconds==b->ctime_seconds&&a->ctime_nanoseconds==b->ctime_nanoseconds;}
static int file(const struct arx_guardian_store_metadata *p,size_t n,uint64_t device)
{return p->kind==ARX_GUARDIAN_STORE_REGULAR&&!p->owner&&!p->group&&p->mode==0600&&p->links==1&&p->size==n&&p->device==device&&p->mtime_nanoseconds>=0&&p->mtime_nanoseconds<1000000000&&p->ctime_nanoseconds>=0&&p->ctime_nanoseconds<1000000000;}
static int dir(const struct arx_guardian_store_metadata *p,uint64_t device)
{return p->kind==ARX_GUARDIAN_STORE_DIRECTORY&&!p->owner&&!p->group&&p->mode==0700&&p->links&&p->device==device;}
static int bad(struct arx_guardian_v2_store *s)
{if(s)s->phase=V2_UNSAFE;return -1;}
static int close_known(struct arx_guardian_v2_store *s,int fd)
{
 if(fd<0)return 0;
 if(arx_guardian_store_close(fd)) {
  if(s->lost_count<16)s->lost[s->lost_count++]=fd;
  return bad(s);
 }
 return 0;
}
static int scan_close(struct arx_guardian_v2_store *s,struct arx_v2_scan *scan)
{
 if(!arx_v2_os_scan_close(scan))return 0;
 if(s->lost_scans_count<4)s->lost_scans[s->lost_scans_count++]=*scan;
 return bad(s);
}
static int valid(struct arx_guardian_v2_store *s)
{return !arx_guardian_installed_admission()&&s==&actual&&s->phase==V2_OPEN&&s->owner&&s->owner->phase==ARX_GUARDIAN_STORE_OPEN;}
static int area_current(struct arx_guardian_v2_store *s,enum arx_v2_area area)
{
 struct arx_guardian_store_metadata held,named;
 const struct arx_guardian_store_metadata *original=area==ARXV2_GENERATIONS?&s->generations_info:&s->confirmations_info;
 int fd=area==ARXV2_GENERATIONS?s->generations:s->confirmations;
 if(arx_guardian_store_stat(fd,&held)||arx_v2_os_area_stat(s->owner->descriptors[3],area,&named)||
  !dir(&held,s->directory.device)||!same(&held,&named)||held.inode!=original->inode||held.device!=original->device)return bad(s);
 /* Children/link count/timestamps change only under this store's fixed writer;
  * the original area inode remains bound independently of those appends. */
 return 0;
}
static int read_fd(int fd,unsigned char *bytes,size_t size)
{
 for(size_t at=0;at<size;){size_t n=size-at;if(n>4096)n=4096;
  if(arx_guardian_initial_read(fd,bytes+at,n,at)!=(ssize_t)n)return -1;at+=n;}
 return 0;
}
static int read_named(struct arx_guardian_v2_store *s,int parent,enum arx_v2_leaf leaf,unsigned char *bytes,size_t size)
{
 struct arx_guardian_store_metadata a,b,c;int fd=-1,result=-1;
 if(arx_v2_os_leaf_stat(parent,leaf,&a)||!file(&a,size,s->directory.device))return bad(s);
 fd=arx_v2_os_leaf(parent,leaf,0);
 if(fd>=3&&!arx_guardian_store_stat(fd,&b)&&same(&a,&b)&&!read_fd(fd,bytes,size)&&
  !arx_guardian_store_stat(fd,&c)&&same(&b,&c)&&!arx_v2_os_leaf_stat(parent,leaf,&c)&&same(&a,&c))result=0;
 if(close_known(s,fd))result=-1;
 return result?bad(s):0;
}
static int write_named(struct arx_guardian_v2_store *s,int parent,enum arx_v2_leaf leaf,const unsigned char *bytes,size_t size)
{
 struct arx_guardian_store_metadata before,written,after;unsigned char check[4096];
 int fd=arx_v2_os_leaf(parent,leaf,1),result=-1;
 if(fd<3||arx_guardian_store_stat(fd,&before)||!file(&before,0,s->directory.device)||
  arx_guardian_initial_write(fd,bytes,size)!=(ssize_t)size||arx_guardian_store_stat(fd,&written)||
  !file(&written,size,s->directory.device)||!identity(&before,&written))goto done;
 for(size_t at=0;at<size;){size_t n=size-at;if(n>sizeof(check))n=sizeof(check);
  if(arx_guardian_initial_read(fd,check,n,at)!=(ssize_t)n||memcmp(check,bytes+at,n))goto done;at+=n;}
 if(arx_guardian_commit_file_sync(fd)||arx_guardian_store_stat(fd,&after)||!same(&written,&after))goto done;
 result=0;
done:
 if(close_known(s,fd))result=-1;
 if(!result&&(arx_v2_os_leaf_stat(parent,leaf,&after)||!same(&written,&after)))result=-1;
 return result?bad(s):0;
}
static struct generation *find(struct arx_guardian_v2_store *s,const unsigned char *id)
{for(unsigned i=0;i<s->count;i++)if(!s->inventory[i].removed&&!memcmp(s->inventory[i].id,id,32))return &s->inventory[i];return NULL;}
static int inner(const unsigned char *b,int armed,struct arx_guardian_record *r)
{
 /* Explicit V2 tag dispatch; V1 parser and its semantics remain untouched. */
 if(memcmp(b,armed?"ARXAR02\n":"ARXCF02\n",8)&&
  (armed||memcmp(b,"ARXRF02\n",8)))return -1;
 static const unsigned fields[]={8,48,80,112,144,176,208,304,336};
 for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++)if(!nz(b+fields[i],32))return -1;
 memset(r,0,sizeof(*r));r->recovered=!memcmp(b,"ARXRF02\n",8);r->sequence=u64(b+40);
 memcpy(r->epoch,b+8,32);memcpy(r->job,b+48,32);memcpy(r->previous_commit,b+80,32);
 memcpy(r->previous_revision,b+112,32);memcpy(r->previous_bundle,b+144,32);
 memcpy(r->candidate_revision,b+176,32);memcpy(r->candidate_bundle,b+208,32);
 memcpy(r->profile,b+240,64);memcpy(r->request,b+304,32);memcpy(r->final_commit,b+336,32);
 static const char profile[64]="openbsd-7.9-routed-static-publish-v1";
 if(memcmp(r->profile,profile,64)||(armed&&(!r->sequence||r->sequence==UINT64_MAX||!memcmp(r->previous_commit,r->final_commit,32))))return -1;
 return 0;
}
static int snapshot(struct arx_guardian_v2_store *s,const unsigned char *b,struct arx_guardian_record *r)
{
 if(!memcmp(b,s->enrollment+40,368))return arx_guardian_record_decode(b,0,r);
 return inner(b,0,r);
}
static int manifest(struct arx_guardian_v2_store *s,const unsigned char *b)
{
 struct arx_guardian_record r,old;unsigned char kind=b[3];
 if((kind!='P'&&kind!='T'&&kind!='B')||memcmp(b,kind=='P'?"ARXPG02\n":kind=='T'?"ARXTG02\n":"ARXBG02\n",8)||
  memcmp(b+8,s->enrollment+8,32)||memcmp(b+40,s->enrollment_hash,32)||!nz(b+72,32)||
  !nz(b+144,32)||nz(b+424,8)||nz(b+528,16)||nz(b+1472,64)||
  !u64(b+400)||u64(b+400)>FRAME||!u64(b+408)||u64(b+408)>FRAME||snapshot(s,b+912,&old))return -1;
 if(kind=='B') {if(snapshot(s,b+544,&r)||r.sequence!=u64(b+104))return -1;}
 else if(inner(b+544,kind=='P',&r)||r.sequence!=u64(b+104)||memcmp(r.epoch,b+72,32)||
  memcmp(r.job,b+112,32)||memcmp(r.request,b+1312,32)||!nz(b+176,32)||!nz(b+208,32)||
  !nz(b+1280,32)||!nz(b+1344,32)||!nz(b+1376,32)||!nz(b+1408,32)||memcmp(r.candidate_bundle,b+1440,32))return -1;
 if(kind=='P'&&(nz(b+272,32)||nz(b+416,8)||nz(b+432,32)))return -1;
 if(kind=='T'&&(!nz(b+272,32)||!u64(b+416)||(!r.recovered&&!nz(b+432,32))))return -1;
 const unsigned char *revision=kind=='P'||r.recovered?r.previous_revision:r.candidate_revision;
 const unsigned char *bundle=kind=='P'||r.recovered?r.previous_bundle:r.candidate_bundle;
 const unsigned char *commit=kind=='P'?r.previous_commit:r.final_commit;
 if(memcmp(b+304,revision,32)||memcmp(b+336,bundle,32)||memcmp(b+368,commit,32))return -1;
 if(kind=='P') {
  const unsigned char *orv=old.recovered?old.previous_revision:old.candidate_revision;
  const unsigned char *ob=old.recovered?old.previous_bundle:old.candidate_bundle;
  if(memcmp(r.previous_commit,old.final_commit,32)||memcmp(r.previous_revision,orv,32)||memcmp(r.previous_bundle,ob,32))return -1;
 }
 return 0;
}
static void selector(struct arx_guardian_v2_store *s,const struct generation *g,unsigned char out[S])
{
 memset(out,0,S);memcpy(out,"ARXCS02\n",8);memcpy(out+8,s->enrollment_hash,32);
 memcpy(out+40,g->bytes+72,32);memcpy(out+72,g->bytes+104,8);out[80]=g->bytes[3];
 memcpy(out+88,g->id,32);memcpy(out+120,g->bytes+368,32);
}
static int shape(struct arx_guardian_v2_store *s,int fd,int pending)
{
 char name[65];int r,seen=0;
 s->scan=(struct arx_v2_scan){NULL,-1,0};
 if(arx_v2_os_scan(fd,&s->scan))return bad(s);
 while((r=arx_v2_os_next(&s->scan,name))==1) {
  int bit=!strcmp(name,"manifest")?1:pending&&!strcmp(name,"bundle")?2:pending&&!strcmp(name,"input")?4:0;
  if(!bit||(seen&bit)){r=-1;break;}seen|=bit;
 }
 if(scan_close(s,&s->scan)||r<0||seen!=(pending?7:1))return bad(s);
 return 0;
}
static int fromhex(const char *p,unsigned char out[32])
{
 if(strlen(p)!=64)return -1;
 for(unsigned i=0;i<32;i++){unsigned char n[2];for(unsigned j=0;j<2;j++) {
  char c=p[2*i+j];if(c>='0'&&c<='9')n[j]=(unsigned char)(c-'0');else if(c>='a'&&c<='f')n[j]=(unsigned char)(c-'a'+10);else return -1;}
  out[i]=(unsigned char)((n[0]<<4)|n[1]);}
 return nz(out,32)?0:-1;
}
static int generation_read(struct arx_guardian_v2_store *s,const unsigned char id[32],struct generation *g)
{
 struct arx_guardian_store_metadata before,opened,after,info;unsigned char h[32];
 int fd=-1,result=-1;
 if(arx_v2_os_generation_stat(s->generations,id,&before)||!dir(&before,s->directory.device))return bad(s);
 fd=arx_v2_os_generation(s->generations,id,0);
 if(fd<3||arx_guardian_store_stat(fd,&opened)||!same(&before,&opened)||read_named(s,fd,ARXV2_MANIFEST,g->bytes,M)||
  hash(g->bytes,M,h)||memcmp(h,id,32)||manifest(s,g->bytes)||shape(s,fd,g->bytes[3]=='P'))goto done;
 g->charge=M;
 if(g->bytes[3]=='P') {
  if(arx_v2_os_leaf_stat(fd,ARXV2_BUNDLE,&info)||!file(&info,(size_t)u64(g->bytes+400),s->directory.device))goto done;
  g->charge+=info.size;
  if(arx_v2_os_leaf_stat(fd,ARXV2_INPUT,&info)||info.size>1024U*1024U||!file(&info,(size_t)info.size,s->directory.device)||!info.size)goto done;
  g->charge+=info.size;
 }
 if(arx_guardian_store_stat(fd,&after)||!same(&opened,&after)||arx_v2_os_generation_stat(s->generations,id,&info)||!same(&after,&info))goto done;
 memcpy(g->id,id,32);g->directory=after;g->live=1;g->observed=s->opened;result=0;
done:if(close_known(s,fd))result=-1;return result?bad(s):0;
}
static int confirmations_read(struct arx_guardian_v2_store *s)
{
 struct arx_v2_scan scan={NULL,-1,0};char name[65];int r=-1;
 if(arx_v2_os_scan(s->confirmations,&scan)){s->scan=scan;return bad(s);}
 while((r=arx_v2_os_next(&scan,name))==1) {
  struct arx_guardian_store_metadata a,b,c;int fd=-1,ok=0;
  if(s->confirm_count==ARX_GUARDIAN_V2_JOBS_MAX){r=-1;break;}
  struct confirmation *x=&s->confirm[s->confirm_count++];
  if(fromhex(name,x->job)||arx_v2_os_confirmation_stat(s->confirmations,x->job,&a)||!file(&a,256,s->directory.device)){r=-1;break;}
  fd=arx_v2_os_confirmation(s->confirmations,x->job,0);
  if(fd>=3&&!arx_guardian_store_stat(fd,&b)&&same(&a,&b)&&!read_fd(fd,x->bytes,256)&&
   !arx_guardian_store_stat(fd,&c)&&same(&b,&c)&&!arx_v2_os_confirmation_stat(s->confirmations,x->job,&c)&&same(&a,&c))ok=1;
  if(close_known(s,fd)||!ok||memcmp(x->bytes,"ARXCG02\n",8)||memcmp(x->bytes+8,s->enrollment_hash,32)||
   memcmp(x->bytes+80,x->job,32)||!nz(x->bytes+40,32)||!nz(x->bytes+112,32)||!nz(x->bytes+144,32)||
   !nz(x->bytes+176,32)||!nz(x->bytes+208,32)||nz(x->bytes+240,16)||
   hash(x->bytes,256,x->digest)){r=-1;break;}
  s->charge+=256;
 }
 if(scan_close(s,&scan))return -1;
 return r<0?bad(s):0;
}
static int inventory(struct arx_guardian_v2_store *s)
{
 /* Separate retained scan so nested generation-shape scans cannot alias it. */
 struct arx_v2_scan outer={NULL,-1,0};char name[65];int r=-1;
 if(arx_v2_os_scan(s->generations,&outer)) {s->scan=outer;return bad(s);}
 while((r=arx_v2_os_next(&outer,name))==1) {
  unsigned char id[32];if(s->count==ARX_GUARDIAN_V2_GENERATIONS_MAX||fromhex(name,id)||find(s,id)) {r=-1;break;}
  struct generation *g=&s->inventory[s->count++];
  if(generation_read(s,id,g)||s->charge>ARX_GUARDIAN_V2_BYTES_MAX-g->charge){r=-1;break;}s->charge+=g->charge;
 }
 if(scan_close(s,&outer))return -1;
 return r<0?bad(s):0;
}
static int terminal_matches(struct arx_guardian_v2_store *s,const struct generation *t)
{
 const unsigned char *b=t->bytes;struct generation *p=find(s,b+272);
 if(!p||p->bytes[3]!='P'||u64(p->bytes+104)==UINT64_MAX||u64(b+104)!=u64(p->bytes+104)+1||
  memcmp(b+8,p->bytes+8,96)||memcmp(b+112,p->bytes+112,160)||
  memcmp(b+464,p->bytes+464,32)||memcmp(b+912,p->bytes+912,560))return -1;
 const unsigned char *r=b+544,*a=p->bytes+544;
 if(memcmp(r+8,a+8,32)||memcmp(r+48,a+48,288))return -1;
 if(nz(b+432,32)) {
  struct confirmation *found=NULL;
  for(unsigned i=0;i<s->confirm_count;i++)if(!s->confirm[i].removed&&!memcmp(s->confirm[i].digest,b+432,32))found=&s->confirm[i];
  if(!found||memcmp(found->bytes+40,b+72,32)||memcmp(found->bytes+72,p->bytes+104,8)||
   memcmp(found->bytes+80,b+112,64))return -1;
 }
 if(!memcmp(r,"ARXCF02\n",8))return memcmp(r+336,a+336,32)||memcmp(b+496,p->id,32)?-1:0;
 return !memcmp(r+336,a+80,32)||!memcmp(r+336,a+336,32)||!memcmp(r+336,a+48,32)||
  !memcmp(r+336,a+304,32)||memcmp(b+496,p->bytes+464,32)?-1:0;
}
static int history_valid(struct arx_guardian_v2_store *s)
{
 for(unsigned i=0;i<s->count;i++)if(!s->inventory[i].removed&&s->inventory[i].bytes[3]=='T'&&
  terminal_matches(s,&s->inventory[i]))return bad(s);
 return 0;
}
static int boot_matches(struct arx_guardian_v2_store *s,const struct generation *g)
{
 const unsigned char *b=g->bytes;
 if(!nz(b+240,32))return u64(b+104)||nz(b+272,32)||nz(b+496,32)||
  memcmp(b+544,s->enrollment+40,368)||memcmp(b+912,s->enrollment+40,368)?-1:0;
 struct generation *prior=find(s,b+240);
 if(!prior||prior==g||prior->bytes[3]=='P'||generation_current(s,prior)||
  (prior->bytes[3]=='T'&&terminal_matches(s,prior))||memcmp(b+104,prior->bytes+104,8)||
  memcmp(b+272,prior->bytes+272,128)||memcmp(b+408,prior->bytes+408,8)||
  memcmp(b+496,prior->bytes+496,32)||memcmp(b+544,prior->bytes+544,368))return -1;
 return 0;
}
static int select_read(struct arx_guardian_v2_store *s,struct arx_guardian_v2_selection *out,int expected)
{
 unsigned char bytes[S],computed[S];struct generation *g;struct arx_guardian_store_metadata d;
 if(read_named(s,s->owner->descriptors[3],ARXV2_CURRENT,bytes,S)||
  (expected&&memcmp(bytes,s->expected,S))||memcmp(bytes,"ARXCS02\n",8)||
  memcmp(bytes+8,s->enrollment_hash,32)||nz(bytes+81,7)||nz(bytes+152,8)||
  (g=find(s,bytes+88))==NULL)return bad(s);
 selector(s,g,computed);if(memcmp(bytes,computed,S)||generation_current(s,g)||
  (g->bytes[3]=='T'&&terminal_matches(s,g))||(g->bytes[3]=='B'&&boot_matches(s,g)))return bad(s);
 if(arx_guardian_store_stat(s->owner->descriptors[3],&d)||!identity(&s->directory,&d))return bad(s);
 if(out){memset(out,0,sizeof(*out));memcpy(out->selector,bytes,S);memcpy(out->manifest,g->bytes,M);
  if(hash(bytes,S,out->selector_digest))return bad(s);
  memcpy(out->generation_digest,g->id,32);memcpy(out->enrollment_digest,s->enrollment_hash,32);
  memcpy(out->instance,g->bytes+8,32);memcpy(out->epoch,g->bytes+72,32);
  memcpy(out->revision,g->bytes+304,32);memcpy(out->bundle,g->bytes+336,32);memcpy(out->commit,g->bytes+368,32);
  out->sequence=u64(g->bytes+104);out->bundle_bytes=u64(g->bytes+408);out->kind=g->bytes[3];out->directory=d;}
 return 0;
}
static int enrollment_read(struct arx_guardian_v2_store *s,unsigned char out[512],int expected)
{
 unsigned char e[512],v[104],h[32];struct arx_guardian_record root;
 if(read_named(s,s->owner->descriptors[3],ARXV2_ENROLLMENT,e,512)||
  read_named(s,s->owner->descriptors[3],ARXV2_VERIFIER,v,104)||
  memcmp(e,"ARXEN02\n",8)||!nz(e+8,32)||memcmp(e+408,v,104)||memcmp(v,"ARXAV01\n",8)||
  arx_guardian_record_decode(e+40,0,&root)||!arx_guardian_record_initial(&root)||
  memcmp(root.epoch,v+8,32)||memcmp(root.final_commit,v+40,32)||!nz(v+72,32)||hash(e,512,h)||
  (expected&&(memcmp(e,s->enrollment,512)||memcmp(h,s->enrollment_hash,32))))return bad(s);
 if(!expected){memcpy(s->enrollment,e,512);memcpy(s->enrollment_hash,h,32);memcpy(s->verifier,v,104);}
 if(out)memcpy(out,e,512);return 0;
}
static struct arx_guardian_v2_material *material_open(struct arx_guardian_v2_store *s,const unsigned char *id,
 const unsigned char *revision,const unsigned char *bundle,size_t size)
{
 struct generation *g=nz(id,32)?find(s,id):NULL;
 if(nz(id,32)&&(!g||g->bytes[3]!='P')){bad(s);return NULL;}
 struct arx_guardian_v2_material *m=g?g->material:s->initial;
 if(m){if(m->generation!=g||m->original!=!g||m->closed||m->size!=size||
   memcmp(m->revision,revision,32)||memcmp(m->bundle_digest,bundle,32)||arx_guardian_v2_material_current(m)){
   bad(s);return NULL;}return m;}
 m=calloc(1,sizeof(*m));if(!m){bad(s);return NULL;}
 m->store=s;m->generation=g;m->directory=m->bundle=m->input=-1;m->original=!g;m->size=size;
 if(g)g->material=m;else s->initial=m;
 m->directory=g?arx_v2_os_generation(s->generations,id,0):s->owner->descriptors[3];
 m->bundle_leaf=g?ARXV2_BUNDLE:ARXV2_INITIAL;m->input_leaf=g?ARXV2_INPUT:ARXV2_INITIAL_INPUT;
 unsigned char *frame=NULL,h[32];size_t offset,pf;
 if(m->directory<3||arx_guardian_store_stat(m->directory,&m->directory_info)||!dir(&m->directory_info,s->directory.device)||
  arx_v2_os_leaf_stat(m->directory,m->bundle_leaf,&m->bundle_info)||!file(&m->bundle_info,size,s->directory.device)||size<24||size>FRAME)goto fail;
 m->bundle=arx_v2_os_leaf(m->directory,m->bundle_leaf,0);
 if(m->bundle<3||(frame=malloc(size))==NULL||read_fd(m->bundle,frame,size)||memcmp(frame,"ARXCB01\n",8))goto fail;
 static const uint32_t caps[]={256U*1024U,64U*1024U,1024U*1024U,2048U*1024U};size_t total=24;
 for(unsigned i=0;i<4;i++){uint32_t n=u32(frame+8+4*i);if(!n||n>caps[i])goto fail;total+=n;}
 if(total!=size||hash(frame,size,h)||memcmp(h,bundle,32)||
  arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,frame+24,u32(frame+8),h)||memcmp(h,revision,32))goto fail;
 offset=24+(size_t)u32(frame+8)+u32(frame+12);pf=u32(frame+16);
 if(arx_v2_os_leaf_stat(m->directory,m->input_leaf,&m->input_info)||!file(&m->input_info,pf,s->directory.device))goto fail;
 m->input=arx_v2_os_leaf(m->directory,m->input_leaf,0);
 if(m->input<3)goto fail;
 unsigned char check[4096];
 for(size_t at=0;at<pf;){size_t n=pf-at;if(n>sizeof(check))n=sizeof(check);
  if(arx_guardian_initial_read(m->input,check,n,at)!=(ssize_t)n||memcmp(check,frame+offset+at,n))goto fail;at+=n;}
 free(frame);
 if(arx_guardian_v2_material_current(m))return NULL;
 memcpy(m->revision,revision,32);memcpy(m->bundle_digest,bundle,32);
 return m;
fail:free(frame);bad(s);return NULL; /* Every acquired descriptor stays in m. */
}
struct arx_guardian_v2_store *arx_guardian_v2_store_open(struct arx_guardian_store_owner *owner)
{
 if(arx_guardian_installed_admission()||arx_guardian_boot_admission()||actual.attempted||!owner||
  owner->phase!=ARX_GUARDIAN_STORE_OPEN||owner->descriptors[3]<3)return NULL;
 actual.attempted=1;actual.phase=V2_UNSAFE;actual.owner=owner;actual.generations=actual.confirmations=-1;
 actual.scan.fd=-1;struct arx_guardian_v2_store *s=&actual;unsigned char format[8];
 if(arx_guardian_store_stat(owner->descriptors[3],&s->directory)||!dir(&s->directory,s->directory.device)||
  arx_guardian_clock(&s->opened))return NULL;
 s->last=s->opened;
 if(read_named(s,owner->descriptors[3],ARXV2_FORMAT,format,8)||memcmp(format,"ARXST02\n",8)||enrollment_read(s,NULL,0))return NULL;
 s->generations=arx_v2_os_area(owner->descriptors[3],ARXV2_GENERATIONS);
 s->confirmations=arx_v2_os_area(owner->descriptors[3],ARXV2_CONFIRMATIONS);
 if(s->generations<3||s->confirmations<3||arx_guardian_store_stat(s->generations,&s->generations_info)||
  arx_guardian_store_stat(s->confirmations,&s->confirmations_info)||area_current(s,ARXV2_GENERATIONS)||area_current(s,ARXV2_CONFIRMATIONS)||
  (s->inventory=calloc(ARX_GUARDIAN_V2_GENERATIONS_MAX,sizeof(*s->inventory)))==NULL||
  (s->confirm=calloc(ARX_GUARDIAN_V2_JOBS_MAX,sizeof(*s->confirm)))==NULL||inventory(s)||confirmations_read(s)||history_valid(s)||
  read_named(s,owner->descriptors[3],ARXV2_CURRENT,s->expected,S)||select_read(s,NULL,1))return NULL;
 s->phase=V2_OPEN;
 unsigned char zero[32]={0};struct arx_guardian_store_metadata initial_info;
 if(arx_v2_os_leaf_stat(owner->descriptors[3],ARXV2_INITIAL,&initial_info)||initial_info.size>FRAME||
  !material_open(s,zero,s->enrollment+40+176,s->enrollment+40+208,(size_t)initial_info.size)||
  !arx_guardian_v2_selected_material(s)){bad(s);return NULL;}
 s->charge+=512+104+8+S+s->initial->size+s->initial->input_info.size;
 if(s->charge>ARX_GUARDIAN_V2_BYTES_MAX){bad(s);return NULL;}
 return s;
}
int arx_guardian_v2_store_begin(struct arx_guardian_store_owner *owner,struct arx_guardian_v2_store **out)
{
 if(out)*out=NULL;
 if(!out||actual.attempted)return -1;
 struct arx_guardian_v2_store *ready=arx_guardian_v2_store_open(owner);
 if(actual.attempted&&actual.owner==owner)*out=&actual;
 return ready?0:-1;
}
int arx_guardian_v2_current(struct arx_guardian_v2_store *s)
{return !valid(s)?-1:area_current(s,ARXV2_GENERATIONS)||area_current(s,ARXV2_CONFIRMATIONS)||enrollment_read(s,NULL,1)||select_read(s,NULL,1)?bad(s):0;}
int arx_guardian_v2_selected(struct arx_guardian_v2_store *s,struct arx_guardian_v2_selection *out)
{
 if(out)memset(out,0,sizeof(*out));
 return !valid(s)||!out?-1:area_current(s,ARXV2_GENERATIONS)||area_current(s,ARXV2_CONFIRMATIONS)||enrollment_read(s,NULL,1)||select_read(s,out,1)?bad(s):0;
}
int arx_guardian_v2_enrollment(struct arx_guardian_v2_store *s,unsigned char out[512])
{if(out)memset(out,0,512);return !valid(s)||!out?-1:enrollment_read(s,out,1);}
int arx_guardian_v2_store_same(struct arx_guardian_v2_store *s,const struct arx_guardian_store_owner *owner)
{return arx_guardian_installed_admission()||s!=&actual||!actual.attempted||actual.owner!=owner||!owner||
 owner->phase!=ARX_GUARDIAN_STORE_OPEN||actual.phase==V2_CLOSED?-1:0;}
const struct arx_guardian_v2_material *arx_guardian_v2_selected_material(struct arx_guardian_v2_store *s)
{
 struct arx_guardian_v2_selection data;
 if(arx_guardian_v2_selected(s,&data))return NULL;
 return material_open(s,data.manifest+496,data.revision,data.bundle,(size_t)data.bundle_bytes);
}
int arx_guardian_v2_material_current(const struct arx_guardian_v2_material *m)
{
 struct arx_guardian_store_metadata d,a,b;
 if(!m||!valid(m->store)||m->closed||m->close_attempted||m->bundle<3||m->input<3)return -1;
 if(!m->original&&!same(&m->directory_info,&m->generation->directory))return bad(m->store);
 if(arx_guardian_store_stat(m->directory,&d)||!(m->original?identity(&d,&m->directory_info):same(&d,&m->directory_info))||
  (!m->original&&(arx_v2_os_generation_stat(m->store->generations,m->generation->id,&a)||!same(&a,&m->directory_info)))||
  arx_guardian_store_stat(m->bundle,&a)||!same(&a,&m->bundle_info)||arx_v2_os_leaf_stat(m->directory,m->bundle_leaf,&b)||!same(&a,&b)||
  arx_guardian_store_stat(m->input,&a)||!same(&a,&m->input_info)||arx_v2_os_leaf_stat(m->directory,m->input_leaf,&b)||!same(&a,&b))return bad(m->store);
 return 0;
}
int arx_guardian_v2_material_input(const struct arx_guardian_v2_material *m)
{return arx_guardian_v2_material_current(m)?-1:m->input;}
size_t arx_guardian_v2_material_size(const struct arx_guardian_v2_material *m)
{return arx_guardian_v2_material_current(m)?0:m->size;}
ssize_t arx_guardian_v2_material_read(const struct arx_guardian_v2_material *m,unsigned char *b,size_t n,size_t at)
{
 if(!b||!n||n>4096||!m||at>m->size||n>m->size-at||arx_guardian_v2_material_current(m))return -1;
 if(arx_guardian_initial_read(m->bundle,b,n,at)!=(ssize_t)n||arx_guardian_v2_material_current(m))return bad(m->store);
 return (ssize_t)n;
}
int arx_guardian_v2_material_retire(const struct arx_guardian_v2_material *view,struct arx_guardian_install_owner *owner)
{
 struct arx_guardian_v2_material *m=(struct arx_guardian_v2_material *)view;
 if(!m||!valid(m->store)||m->closed||m->close_attempted||arx_guardian_install_material_retired(owner,m))return -1;
 m->close_attempted=1;int result=0;
 if(close_known(m->store,m->bundle))result=-1;else m->bundle=-1;
 if(close_known(m->store,m->input))result=-1;else m->input=-1;
 if(!m->original){if(close_known(m->store,m->directory))result=-1;else m->directory=-1;}
 if(result)return -1;m->closed=1;return 0;
}
static int release_material(struct arx_guardian_v2_material *m)
{
 if(!m||m->closed)return 0;
 if(m->close_attempted)return -1;
 m->close_attempted=1;int result=0;
 if(close_known(m->store,m->bundle))result=-1;else m->bundle=-1;
 if(close_known(m->store,m->input))result=-1;else m->input=-1;
 if(!m->original){if(close_known(m->store,m->directory))result=-1;else m->directory=-1;}
 if(!result)m->closed=1;return result;
}
int arx_guardian_v2_store_release(struct arx_guardian_v2_store *s,struct arx_guardian_install_owner *owner)
{
 if(!valid(s)||s->active||s->release_attempted||s->lost_count||s->lost_scans_count||
  arx_guardian_install_store_retired(owner,s))return -1;
 s->release_attempted=1;int result=0;
 /* Keep all individual owner histories, including every failed close number. */
 if(release_material(s->initial))result=-1;
 for(unsigned i=0;i<s->count;i++)if(release_material(s->inventory[i].material))result=-1;
 if(close_known(s,s->generations))result=-1;else s->generations=-1;
 if(close_known(s,s->confirmations))result=-1;else s->confirmations=-1;
 if(arx_guardian_install_store_retired(owner,s))result=-1;
 s->phase=result?V2_UNSAFE:V2_CLOSED;return result;
}

static int generation_current(struct arx_guardian_v2_store *s,const struct generation *g)
{
 struct arx_guardian_store_metadata before,opened,after;unsigned char bytes[M];int fd=-1,r=-1;
 if(arx_v2_os_generation_stat(s->generations,g->id,&before)||!same(&before,&g->directory))return bad(s);
 fd=arx_v2_os_generation(s->generations,g->id,0);
 if(fd>=3&&!arx_guardian_store_stat(fd,&opened)&&same(&before,&opened)&&
  !read_named(s,fd,ARXV2_MANIFEST,bytes,M)&&!memcmp(bytes,g->bytes,M)&&
  !arx_guardian_store_stat(fd,&after)&&same(&opened,&after)&&
  !arx_v2_os_generation_stat(s->generations,g->id,&after)&&same(&before,&after))r=0;
 if(close_known(s,fd))r=-1;return r?bad(s):0;
}
static int reserve(struct arx_guardian_v2_store *s,uint64_t bytes,unsigned generations)
{
 if(s->count>ARX_GUARDIAN_V2_GENERATIONS_MAX-generations||bytes>ARX_GUARDIAN_V2_BYTES_MAX||
  s->charge>ARX_GUARDIAN_V2_BYTES_MAX-bytes||arx_v2_os_space(s->owner->descriptors[3],bytes))return -1;
 return 0;
}
static struct generation *seal(struct arx_guardian_v2_store *s,const unsigned char bytes[M],const unsigned char *frame,size_t size)
{
 unsigned char id[32];int fd=-1,ok=0;
 if(s->count==ARX_GUARDIAN_V2_GENERATIONS_MAX||hash(bytes,M,id)||find(s,id))return NULL;
 struct generation *g=&s->inventory[s->count++];memcpy(g->id,id,32);memcpy(g->bytes,bytes,M);
 fd=arx_v2_os_generation(s->generations,id,1);
 if(fd<3)goto done;
 if(frame) {
  size_t offset=24+(size_t)u32(frame+8)+u32(frame+12),pf=u32(frame+16);
  if(offset>size||pf>size-offset||write_named(s,fd,ARXV2_BUNDLE,frame,size)||write_named(s,fd,ARXV2_INPUT,frame+offset,pf))goto done;
 }
 if(write_named(s,fd,ARXV2_MANIFEST,bytes,M)||arx_guardian_commit_directory_sync(fd)||
  arx_guardian_commit_directory_sync(s->generations))goto done;
 ok=1;
done:
 if(close_known(s,fd))ok=0;
 if(!ok){bad(s);return NULL;}
 if(generation_read(s,id,g)){bad(s);return NULL;}
 s->charge+=g->charge;return g;
}
static int selection_data(struct arx_guardian_v2_store *s,struct generation *g,struct arx_guardian_v2_selection *out)
{
 memset(out,0,sizeof(*out));selector(s,g,out->selector);memcpy(out->manifest,g->bytes,M);
 if(hash(out->selector,S,out->selector_digest))return bad(s);
 memcpy(out->generation_digest,g->id,32);memcpy(out->enrollment_digest,s->enrollment_hash,32);
 memcpy(out->instance,g->bytes+8,32);memcpy(out->epoch,g->bytes+72,32);memcpy(out->revision,g->bytes+304,32);
 memcpy(out->bundle,g->bytes+336,32);memcpy(out->commit,g->bytes+368,32);
 out->kind=g->bytes[3];out->sequence=u64(g->bytes+104);out->bundle_bytes=u64(g->bytes+408);return 0;
}
int arx_guardian_v2_lookup(struct arx_guardian_v2_store *s,const struct arx_guardian_v2_apply_binding *b,struct arx_guardian_v2_selection *out)
{
 if(out)memset(out,0,sizeof(*out));
 if(!valid(s)||!b||!out||!nz(b->principal,32)||!nz(b->key_digest,32)||arx_guardian_v2_current(s))return -1;
 struct generation *match=NULL;
 for(unsigned i=0;i<s->count;i++) {
  struct generation *g=&s->inventory[i];if(g->removed||g->bytes[3]!='P'||memcmp(g->bytes+144,b->principal,32)||memcmp(g->bytes+1344,b->key_digest,32))continue;
  if(match||memcmp(g->bytes+208,b->request,32)||memcmp(g->bytes+1440,b->candidate_bundle,32))return -1;
  match=g;
 }
 if(!match)return 0;
 struct generation *result=match;
 for(unsigned i=0;i<s->count;i++)if(!s->inventory[i].removed&&s->inventory[i].bytes[3]=='T'&&!memcmp(s->inventory[i].bytes+272,match->id,32)) {
  if(result!=match||terminal_matches(s,&s->inventory[i]))return bad(s);result=&s->inventory[i];
 }
 if(generation_current(s,match)||generation_current(s,result)||selection_data(s,result,out))return -1;
 return 1;
}
static int binding_valid(struct arx_guardian_v2_store *s,const struct arx_guardian_v2_apply_binding *b,const struct arx_guardian_v2_selection *old)
{
 const unsigned char *fields[]={b->principal,b->operation,b->request,b->plan,b->job,b->request_id,b->commit,b->key_digest,b->expected_selector_digest,b->action_digest,b->candidate_bundle};
 unsigned char principal[32];
 for(unsigned i=0;i<sizeof(fields)/sizeof(fields[0]);i++)if(!nz(fields[i],32))return -1;
 if(hash(s->verifier,104,principal)||memcmp(principal,b->principal,32)||memcmp(b->expected_selector_digest,old->selector_digest,32)||
  !memcmp(b->job,b->request_id,32)||!memcmp(b->job,b->commit,32)||!memcmp(b->request_id,b->commit,32)||
  !memcmp(b->commit,old->commit,32)||!memcmp(b->commit,s->enrollment+40+336,32))return -1;
 for(unsigned i=0;i<s->count;i++)if(!s->inventory[i].removed) {
  const unsigned char *g=s->inventory[i].bytes;
  if(!memcmp(g+544+336,b->commit,32)||(g[3]=='P'&&
   (!memcmp(g+112,b->job,32)||!memcmp(g+1312,b->request_id,32))))return -1;
 }
 return 0;
}
static int unknown_job(struct arx_guardian_v2_store *s)
{
 if(history_valid(s))return -1;
 for(unsigned i=0;i<s->count;i++) {
  struct generation *p=&s->inventory[i];if(p->removed||p->bytes[3]!='P')continue;
  unsigned terminals=0;
  for(unsigned j=0;j<s->count;j++)if(!s->inventory[j].removed&&s->inventory[j].bytes[3]=='T'&&
   !memcmp(s->inventory[j].bytes+272,p->id,32)) {
   if(terminal_matches(s,&s->inventory[j]))return -1;terminals++;
  }
  if(terminals!=1)return -1;
 }
 return 0;
}
const struct arx_guardian_v2_pending *arx_guardian_v2_pending_prepare(struct arx_guardian_v2_store *s,
 const struct arx_guardian_compiler_attempt *compiler,const struct arx_guardian_v2_apply_binding *b)
{
 struct arx_guardian_v2_selection old,lookup;size_t size=0;const unsigned char *frame;
 unsigned char bytes[M]={0},h[32],revision[32];
 if(!valid(s)||!b||!compiler||s->active||boot_incomplete(s)||s->jobs==ARX_GUARDIAN_V2_JOBS_MAX||
  arx_guardian_v2_selected(s,&old)||old.kind=='P'||old.sequence>UINT64_MAX-2||unknown_job(s)||binding_valid(s,b,&old)||
  arx_guardian_v2_lookup(s,b,&lookup)!=0||arx_guardian_compiler_attempt_current(compiler)||
  (frame=arx_guardian_compiler_attempt_output(compiler,&size))==NULL||size<24||size>FRAME||
  arx_guardian_initial_baseline_size(frame)!=size||hash(frame,size,h)||memcmp(h,b->candidate_bundle,32)||
  arx_guardian_initial_digest(ARX_GUARDIAN_INITIAL_POLICY_HASH,frame+24,u32(frame+8),revision)||
  (!memcmp(revision,old.revision,32)&&!memcmp(h,old.bundle,32)))return NULL;
 if(reserve(s,2U*M+2U*S+256+size+u32(frame+16),2))return NULL;
 struct arx_guardian_v2_pending *p=calloc(1,sizeof(*p));if(!p)return NULL;
 p->store=s;p->binding=*b;p->attempted=1;s->active=p;s->jobs++;
 p->previous=(struct arx_guardian_v2_material *)arx_guardian_v2_selected_material(s);if(!p->previous)goto fail;
 memcpy(bytes,"ARXPG02\n",8);memcpy(bytes+8,s->enrollment+8,32);memcpy(bytes+40,s->enrollment_hash,32);
 memcpy(bytes+72,old.epoch,32);put64(bytes+104,old.sequence+1);memcpy(bytes+112,b->job,32);
 memcpy(bytes+144,b->principal,32);memcpy(bytes+176,b->operation,32);memcpy(bytes+208,b->request,32);
 memcpy(bytes+240,old.generation_digest,32);memcpy(bytes+304,old.revision,32);memcpy(bytes+336,old.bundle,32);memcpy(bytes+368,old.commit,32);
 put64(bytes+400,size);put64(bytes+408,old.bundle_bytes);memcpy(bytes+464,old.manifest+496,32);memcpy(bytes+496,old.manifest+496,32);
 unsigned char *r=bytes+544;memcpy(r,"ARXAR02\n",8);memcpy(r+8,old.epoch,32);put64(r+40,old.sequence+1);
 memcpy(r+48,b->job,32);memcpy(r+80,old.commit,32);memcpy(r+112,old.revision,32);memcpy(r+144,old.bundle,32);
 memcpy(r+176,revision,32);memcpy(r+208,h,32);memcpy(r+240,old.manifest+544+240,64);
 memcpy(r+304,b->request_id,32);memcpy(r+336,b->commit,32);memcpy(bytes+912,old.manifest+544,368);
 memcpy(bytes+1280,b->plan,32);memcpy(bytes+1312,b->request_id,32);memcpy(bytes+1344,b->key_digest,32);
 memcpy(bytes+1376,b->expected_selector_digest,32);memcpy(bytes+1408,b->action_digest,32);memcpy(bytes+1440,b->candidate_bundle,32);
 if(manifest(s,bytes)||arx_guardian_compiler_attempt_current(compiler)||
  (p->generation=seal(s,bytes,frame,size))==NULL||arx_guardian_compiler_attempt_current(compiler)||arx_guardian_v2_current(s))goto fail;
 p->candidate=material_open(s,p->generation->id,revision,h,size);if(!p->candidate)goto fail;
 memcpy(p->publication.before,s->expected,S);selector(s,p->generation,p->publication.after);
 return p;
fail:bad(s);return NULL;
}
static int publication_file(struct arx_guardian_v2_store *s,struct publication *p)
{
 if(p->phase||memcmp(s->expected,p->before,S)||arx_guardian_v2_current(s))return -1;
 p->phase=-1;
 if(write_named(s,s->owner->descriptors[3],ARXV2_SCRATCH,p->after,S))return -1;
 p->phase=1;return 0;
}
static int publication_publish(struct arx_guardian_v2_store *s,struct publication *p)
{
 unsigned char check[S];
 if(p->phase!=1||memcmp(s->expected,p->before,S)||arx_guardian_v2_current(s)||
  read_named(s,s->owner->descriptors[3],ARXV2_SCRATCH,check,S)||memcmp(check,p->after,S))return bad(s);
 p->phase=-1;if(arx_v2_os_publish(s->owner->descriptors[3]))return bad(s);p->phase=2;return 0;
}
static int publication_sync(struct arx_guardian_v2_store *s,struct publication *p)
{
 if(p->phase!=2)return -1;p->phase=-1;
 if(arx_guardian_commit_directory_sync(s->owner->descriptors[3]))return bad(s);p->phase=3;return 0;
}
static int publication_verify(struct arx_guardian_v2_store *s,struct publication *p)
{
 unsigned char check[S];
 if(p->phase!=3||read_named(s,s->owner->descriptors[3],ARXV2_CURRENT,check,S)||memcmp(check,p->after,S))return bad(s);
 /* Only this completed exact publication advances this SAME owner's expectation. */
 memcpy(s->expected,check,S);if(select_read(s,NULL,1))return -1;p->phase=4;return 0;
}
int arx_guardian_v2_pending_publish(const struct arx_guardian_v2_pending *view)
{
 struct arx_guardian_v2_pending *p=(struct arx_guardian_v2_pending *)view;
 if(!p||!valid(p->store)||p->store->active!=p||p->published||generation_current(p->store,p->generation))return -1;
 if(publication_file(p->store,&p->publication)||publication_publish(p->store,&p->publication)||
  publication_sync(p->store,&p->publication)||publication_verify(p->store,&p->publication))return bad(p->store);
 p->published=1;return 0;
}
int arx_guardian_v2_pending_selected(const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_selection *out)
{if(out)memset(out,0,sizeof(*out));return !p||!out||!valid(p->store)||generation_current(p->store,p->generation)?-1:selection_data(p->store,p->generation,out);}
int arx_guardian_v2_pending_binding(const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_apply_binding *out)
{if(out)memset(out,0,sizeof(*out));if(!p||!out||!valid(p->store)||generation_current(p->store,p->generation))return -1;*out=p->binding;return 0;}
const struct arx_guardian_v2_material *arx_guardian_v2_pending_material(const struct arx_guardian_v2_pending *p,enum arx_guardian_v2_material_kind kind)
{
 if(!p||!valid(p->store)||generation_current(p->store,p->generation))return NULL;
 struct arx_guardian_v2_material *m=kind==ARX_GUARDIAN_V2_PREVIOUS?p->previous:kind==ARX_GUARDIAN_V2_CANDIDATE?p->candidate:NULL;
 return !m||arx_guardian_v2_material_current(m)?NULL:m;
}

static int confirmation_write(struct arx_guardian_v2_pending *p,struct arx_guardian_lan_owner *lan,unsigned char digest[32])
{
 struct arx_guardian_v2_store *s=p->store;struct arx_guardian_v2_confirmation_data data;
 unsigned char bytes[256]={0},check[256];struct arx_guardian_store_metadata a,b,c;
 if(s->confirm_count==ARX_GUARDIAN_V2_JOBS_MAX||arx_guardian_lan_confirmation_data(lan,p,&data)||
  memcmp(data.bootstrap,"ARXVL02\n",8)||memcmp(data.result,"ARXVA02\n",8)||data.result[40]!=2||
  !nz(data.nonce,32)||memcmp(data.nonce,data.bootstrap+8,32)||memcmp(data.nonce,data.result+8,32)||
  memcmp(data.bootstrap+40,p->generation->bytes+72,32)||memcmp(data.bootstrap+72,p->binding.job,32)||
  memcmp(data.bootstrap+104,p->binding.request_id,32)||memcmp(data.bootstrap+136,p->generation->bytes+544+176,64)||
  memcmp(data.bootstrap+200,p->binding.commit,32)||memcmp(data.bootstrap+424,s->verifier,104)||
  memcmp(data.bootstrap+232,s->verifier+40,32)||memcmp(data.bootstrap+264,p->generation->bytes+544+240,64)||
  memcmp(data.bootstrap+328,p->generation->bytes+104,8))return bad(s);
 memcpy(bytes,"ARXCG02\n",8);memcpy(bytes+8,s->enrollment_hash,32);memcpy(bytes+40,p->generation->bytes+72,32);
 memcpy(bytes+72,p->generation->bytes+104,8);memcpy(bytes+80,p->binding.job,32);memcpy(bytes+112,p->binding.principal,32);
 memcpy(bytes+144,data.nonce,32);
 if(hash(data.bootstrap,528,bytes+176)||hash(data.result,41,bytes+208)||hash(bytes,256,digest))return bad(s);
 int fd=arx_v2_os_confirmation(s->confirmations,p->binding.job,1),ok=0;
 if(fd>=3&&!arx_guardian_store_stat(fd,&a)&&file(&a,0,s->directory.device)&&
  arx_guardian_initial_write(fd,bytes,256)==256&&!arx_guardian_store_stat(fd,&b)&&file(&b,256,s->directory.device)&&identity(&a,&b)&&
  !read_fd(fd,check,256)&&!memcmp(check,bytes,256)&&!arx_guardian_commit_file_sync(fd)&&
  !arx_guardian_store_stat(fd,&c)&&same(&b,&c))ok=1;
 if(close_known(s,fd))ok=0;
 if(!ok||arx_v2_os_confirmation_stat(s->confirmations,p->binding.job,&c)||!same(&b,&c)||
  arx_guardian_commit_directory_sync(s->confirmations))return bad(s);
 struct confirmation *x=&s->confirm[s->confirm_count++];memcpy(x->job,p->binding.job,32);memcpy(x->bytes,bytes,256);memcpy(x->digest,digest,32);s->charge+=256;
 return 0;
}
static struct arx_guardian_v2_terminal *terminal_prepare(const struct arx_guardian_v2_pending *view,struct arx_guardian_lan_owner *lan,const unsigned char *commit)
{
 struct arx_guardian_v2_pending *p=(struct arx_guardian_v2_pending *)view;
 if(!p||!valid(p->store)||p->store->active!=p||!p->published||p->terminal_attempted||(p->restart_only&&lan)||
  arx_guardian_v2_current(p->store)||generation_current(p->store,p->generation))return NULL;
 struct arx_guardian_v2_store *s=p->store;
 if(!lan&&(!commit||!nz(commit,32)||!memcmp(commit,p->binding.commit,32)||!memcmp(commit,p->binding.job,32)||
  !memcmp(commit,p->binding.request_id,32)||!memcmp(commit,p->generation->bytes+368,32)))return NULL;
 if(!lan) {
  if(!memcmp(commit,s->enrollment+40+336,32))return NULL;
  for(unsigned i=0;i<s->count;i++)if(!s->inventory[i].removed&&!memcmp(commit,s->inventory[i].bytes+544+336,32))return NULL;
 }
 if(reserve(s,M+S+256,1))return NULL;
 p->terminal_attempted=1;
 struct arx_guardian_v2_terminal *t=calloc(1,sizeof(*t));if(!t){bad(s);return NULL;}t->pending=p;
 unsigned char bytes[M];memcpy(bytes,p->generation->bytes,M);memcpy(bytes,"ARXTG02\n",8);
 put64(bytes+104,u64(bytes+104)+1);memcpy(bytes+272,p->generation->id,32);
 uint64_t now;if(arx_guardian_clock(&now)||!now||now<s->last){bad(s);return NULL;}s->last=now;put64(bytes+416,now);
 unsigned char *r=bytes+544;memcpy(r,lan?"ARXCF02\n":"ARXRF02\n",8);memcpy(r+40,bytes+104,8);
 if(lan) {
  if(arx_guardian_v2_material_current(p->candidate)||confirmation_write(p,lan,bytes+432)){bad(s);return NULL;}
  memcpy(bytes+304,r+176,32);memcpy(bytes+336,r+208,32);memcpy(bytes+368,r+336,32);
  memcpy(bytes+408,bytes+400,8);memcpy(bytes+496,p->generation->id,32);
 } else {
  if(arx_guardian_v2_material_current(p->previous)){bad(s);return NULL;}
  memcpy(r+336,commit,32);memcpy(bytes+304,r+112,32);memcpy(bytes+336,r+144,32);memcpy(bytes+368,commit,32);
  memcpy(bytes+496,p->generation->bytes+464,32);
 }
 if(manifest(s,bytes)||(t->generation=seal(s,bytes,NULL,0))==NULL||terminal_matches(s,t->generation)){bad(s);return NULL;}
 memcpy(t->publication.before,s->expected,S);selector(s,t->generation,t->publication.after);return t;
}
const struct arx_guardian_v2_terminal *arx_guardian_v2_confirm_prepare(const struct arx_guardian_v2_pending *p,struct arx_guardian_lan_owner *lan)
{return !lan?NULL:terminal_prepare(p,lan,NULL);}
const struct arx_guardian_v2_terminal *arx_guardian_v2_recover_prepare(const struct arx_guardian_v2_pending *p,const unsigned char commit[32])
{return terminal_prepare(p,NULL,commit);}
static int terminal_valid(const struct arx_guardian_v2_terminal *t)
{return t&&t->pending&&valid(t->pending->store)&&t->pending->store->active==t->pending;}
int arx_guardian_v2_terminal_file_sync(const struct arx_guardian_v2_terminal *view)
{
 struct arx_guardian_v2_terminal *t=(struct arx_guardian_v2_terminal *)view;
 return !terminal_valid(t)?-1:generation_current(t->pending->store,t->generation)||
  publication_file(t->pending->store,&t->publication)?-1:0;
}
int arx_guardian_v2_terminal_publish(const struct arx_guardian_v2_terminal *view)
{
 struct arx_guardian_v2_terminal *t=(struct arx_guardian_v2_terminal *)view;
 return !terminal_valid(t)?-1:publication_publish(t->pending->store,&t->publication);
}
int arx_guardian_v2_terminal_directory_sync(const struct arx_guardian_v2_terminal *view)
{
 struct arx_guardian_v2_terminal *t=(struct arx_guardian_v2_terminal *)view;
 return !terminal_valid(t)?-1:publication_sync(t->pending->store,&t->publication);
}
int arx_guardian_v2_terminal_verify(const struct arx_guardian_v2_terminal *view)
{
 struct arx_guardian_v2_terminal *t=(struct arx_guardian_v2_terminal *)view;
 return !terminal_valid(t)?-1:publication_verify(t->pending->store,&t->publication);
}
int arx_guardian_v2_terminal_finish(const struct arx_guardian_v2_terminal *t,struct arx_guardian_install_owner *owner)
{
 if(!terminal_valid(t)||t->publication.phase!=4||arx_guardian_v2_current(t->pending->store)||
  arx_guardian_install_retention_current(owner,t->pending->store))return -1;
 t->pending->store->active=NULL;return 0;
}
/* Boot keeps the same protected store, material and actual root load owner.
 * Returned selections remain DATA; only the root's concrete predicate can
 * corroborate its original loader/reap/clear/PF map during this lifetime. */
static int boot_issued(const struct arx_guardian_v2_boot *b)
{return b&&actual.boot==b&&b->store==&actual&&valid(b->store)&&!arx_guardian_boot_admission();}
static int boot_bad(struct arx_guardian_v2_boot *b)
{b->phase=BOOT_UNSAFE;return bad(b->store);}
static int boot_history(struct arx_guardian_v2_store *s,const struct generation *selected_pending)
{
 if(history_valid(s))return -1;
 for(unsigned i=0;i<s->count;i++) {
  struct generation *p=&s->inventory[i];if(p->removed||p->bytes[3]!='P')continue;
  unsigned terminals=0;
  for(unsigned j=0;j<s->count;j++) {
   struct generation *t=&s->inventory[j];
   if(!t->removed&&t->bytes[3]=='T'&&!memcmp(t->bytes+272,p->id,32)) {
    if(terminal_matches(s,t))return -1;terminals++;
   }
  }
  if(terminals!=(p==selected_pending?0U:1U))return -1;
 }
 return 0;
}
static int boot_loaded(struct arx_guardian_v2_boot *b)
{
 /* Deliberately no selected/current-store read across a known rename window.
  * The fixed root predicate checks native ownership and material independently. */
 return !boot_issued(b)||!b->material||arx_guardian_v2_material_current(b->material)||
  arx_guardian_install_boot_loaded_current(b->owner,b->store,b->material)?-1:0;
}
static int boot_refresh(struct arx_guardian_v2_boot *b,const struct generation *expected)
{
 struct arx_guardian_v2_selection selected;
 if(arx_guardian_v2_selected(b->store,&selected)||memcmp(selected.generation_digest,expected->id,32)||
  memcmp(selected.revision,b->selected.revision,32)||memcmp(selected.bundle,b->selected.bundle,32)||
  selected.bundle_bytes!=b->selected.bundle_bytes||boot_loaded(b))return boot_bad(b);
 b->selected=selected;return 0;
}
#ifdef ARX_COMMISSIONED_BOOT
/* Walk only the inventory already admitted by the V2 store. Every retained
 * generation must belong to this tip. Stale tips and incomplete history stop
 * boot before loading any selected PF material. */
static int commissioned_history(struct arx_guardian_v2_store *s, struct generation *g, int retain)
{
 unsigned char selected[S], digest[32], genesis[32];
 if (fromhex(ARX_RECOVERY_SELECTOR_SHA256, genesis)) return -1;
 for (unsigned visited = 1; g && visited <= s->count; visited++) {
  const unsigned char *b = g->bytes;
  if (generation_current(s, g)) return -1;
  if (retain) g->marked = 1;
  if (b[3] == 'T') {
   if (terminal_matches(s, g)) return -1;
   g = find(s, b + 272);
  } else if (b[3] == 'B') {
   if (boot_matches(s, g)) return -1;
   if (!nz(b + 240, 32)) {
    selector(s, g, selected);
    return visited == s->count && !hash(selected, S, digest) &&
        !memcmp(digest, genesis, sizeof(genesis)) ? 0 : -1;
   }
   g = find(s, b + 240);
  } else {
   g = find(s, b + 240);
   if (!g || g->bytes[3] == 'P' || u64(g->bytes + 104) == UINT64_MAX ||
       u64(b + 104) != u64(g->bytes + 104) + 1 ||
       memcmp(b + 72, g->bytes + 72, 32) || memcmp(b + 912, g->bytes + 544, 368)) return -1;
   selector(s, g, selected);
   if (hash(selected, S, digest) || memcmp(digest, b + 1376, sizeof(digest))) return -1;
  }
 }
 return -1;
}
#endif

int arx_guardian_v2_boot_begin(struct arx_guardian_v2_store *s,struct arx_guardian_install_owner *owner,
 struct arx_guardian_v2_boot **out)
{
 if(out)*out=NULL;
 if(!out||!valid(s)||arx_guardian_boot_admission()||!owner||s->active||s->boot_attempted||
  arx_guardian_install_boot_store_current(owner,s))return -1;
 s->boot_attempted=1;s->boot=calloc(1,sizeof(*s->boot));if(!s->boot)return bad(s);
 struct arx_guardian_v2_boot *b=s->boot;*out=b;b->store=s;b->owner=owner;
 if(arx_guardian_v2_selected(s,&b->selected))return boot_bad(b);
 struct generation *g=find(s,b->selected.generation_digest);
 if(!g||
#ifdef ARX_COMMISSIONED_BOOT
  commissioned_history(s,g,0)||
#endif
  boot_history(s,g->bytes[3]=='P'?g:NULL)||
  reserve(s,g->bytes[3]=='P'?2U*M+2U*S+256U:M+S,g->bytes[3]=='P'?2U:1U)||
  (b->material=(struct arx_guardian_v2_material *)arx_guardian_v2_selected_material(s))==NULL||
  arx_guardian_install_boot_store_current(owner,s))return boot_bad(b);
 if(g->bytes[3]=='P') {
  struct arx_guardian_v2_pending *p=calloc(1,sizeof(*p));if(!p)return boot_bad(b);
  b->pending=p;p->store=s;p->generation=g;p->previous=b->material;
  p->attempted=p->published=p->restart_only=1;
  memcpy(p->binding.principal,g->bytes+144,32);memcpy(p->binding.operation,g->bytes+176,32);
  memcpy(p->binding.request,g->bytes+208,32);memcpy(p->binding.plan,g->bytes+1280,32);
  memcpy(p->binding.job,g->bytes+112,32);memcpy(p->binding.request_id,g->bytes+1312,32);
  memcpy(p->binding.commit,g->bytes+544+336,32);memcpy(p->binding.key_digest,g->bytes+1344,32);
  memcpy(p->binding.expected_selector_digest,g->bytes+1376,32);memcpy(p->binding.action_digest,g->bytes+1408,32);
  memcpy(p->binding.candidate_bundle,g->bytes+1440,32);
 }
 b->phase=BOOT_SELECTED;return 0;
}
int arx_guardian_v2_boot_selected(const struct arx_guardian_v2_boot *b,struct arx_guardian_v2_selection *out)
{
 if(out)memset(out,0,sizeof(*out));
 if(!out||!boot_issued(b)||b->phase==BOOT_UNSAFE)return -1;
 if(arx_guardian_v2_selected(b->store,out)||memcmp(out->selector,b->selected.selector,S)||
  arx_guardian_v2_material_current(b->material))return bad(b->store);
 return 0;
}
const struct arx_guardian_v2_material *arx_guardian_v2_boot_material(const struct arx_guardian_v2_boot *b)
{
 struct arx_guardian_v2_selection selected;
 return arx_guardian_v2_boot_selected(b,&selected)?NULL:b->material;
}
int arx_guardian_v2_boot_recover(struct arx_guardian_v2_boot *b)
{
 unsigned char commit[32];struct arx_guardian_v2_selection selected;
 if(!boot_issued(b)||b->phase!=BOOT_SELECTED||!b->pending||b->recover_attempted)return -1;
 b->recover_attempted=1;
 if(arx_guardian_v2_boot_selected(b,&selected)||boot_loaded(b)||
  boot_history(b->store,b->pending->generation))return boot_bad(b);
 b->phase=BOOT_UNSAFE;b->store->active=b->pending;
 if(arx_guardian_install_boot_entropy(b->owner,b->store,commit)||boot_loaded(b)||
  (b->terminal=arx_guardian_v2_recover_prepare(b->pending,commit))==NULL||boot_loaded(b)||
  arx_guardian_v2_terminal_file_sync(b->terminal)||boot_loaded(b)||
  arx_guardian_v2_terminal_publish(b->terminal)||boot_loaded(b)||
  arx_guardian_v2_terminal_directory_sync(b->terminal)||boot_loaded(b)||
  arx_guardian_v2_terminal_verify(b->terminal)||boot_loaded(b)||
  boot_refresh(b,b->terminal->generation))return boot_bad(b);
 /* No normal terminal_finish/retention predicate: that requires a completed
  * boot snapshot. This exact known RF+loaded map alone ends private recovery. */
 b->store->active=NULL;b->phase=BOOT_RECOVERED;return 0;
}
int arx_guardian_v2_boot_checkpoint(struct arx_guardian_v2_boot *b)
{
 unsigned char epoch[32],bytes[M];struct arx_guardian_v2_selection selected;
 if(!boot_issued(b)||(b->phase!=BOOT_SELECTED&&b->phase!=BOOT_RECOVERED)||
  b->selected.kind=='P'||b->checkpoint_attempted||b->store->active)return -1;
 b->checkpoint_attempted=1;
 if(arx_guardian_v2_boot_selected(b,&selected)||boot_loaded(b)||boot_history(b->store,NULL))return boot_bad(b);
 b->phase=BOOT_UNSAFE;
 if(arx_guardian_install_boot_entropy(b->owner,b->store,epoch)||boot_loaded(b)||!nz(epoch,32)||
  !memcmp(epoch,b->store->enrollment+40+8,32))return boot_bad(b);
 for(unsigned i=0;i<b->store->count;i++)if(!b->store->inventory[i].removed&&
  !memcmp(epoch,b->store->inventory[i].bytes+72,32))return boot_bad(b);
 memcpy(bytes,selected.manifest,M);memcpy(bytes,"ARXBG02\n",8);memcpy(bytes+72,epoch,32);
 memcpy(bytes+240,selected.generation_digest,32);memset(bytes+416,0,8);
 if(reserve(b->store,M+S,1)||manifest(b->store,bytes)||
  (b->checkpoint=seal(b->store,bytes,NULL,0))==NULL||boot_matches(b->store,b->checkpoint)||boot_loaded(b))return boot_bad(b);
 memcpy(b->publication.before,b->store->expected,S);selector(b->store,b->checkpoint,b->publication.after);
 if(publication_file(b->store,&b->publication)||boot_loaded(b)||
  publication_publish(b->store,&b->publication)||boot_loaded(b)||
  publication_sync(b->store,&b->publication)||boot_loaded(b)||
  publication_verify(b->store,&b->publication)||boot_loaded(b)||
  boot_refresh(b,b->checkpoint))return boot_bad(b);
 b->phase=BOOT_FINISHED;return 0;
}
static struct generation *job_terminal(struct arx_guardian_v2_store *s,const struct generation *p)
{
 struct generation *found=NULL;
 for(unsigned i=0;i<s->count;i++) {
  struct generation *g=&s->inventory[i];
  if(g->bytes[3]=='T'&&!memcmp(g->bytes+272,p->id,32)) {
   if(found)return NULL;found=g;
  }
 }
 return found;
}
static void mark(struct arx_guardian_v2_store *s,const unsigned char *id)
{struct generation *g=nz(id,32)?find(s,id):NULL;if(g)g->marked=1;}
static int eligible(struct arx_guardian_v2_store *s,struct generation *g,uint64_t now,const unsigned char *epoch)
{
 if(g->removed||g->marked||g->bytes[3]=='B'||(g->material&&!g->material->closed))return 0;
 struct generation *terminal=g->bytes[3]=='T'?g:job_terminal(s,g);
 /* Same-epoch key/registration metadata is replay-referenced. Only an already
  * qualified context change can make it stale; never mint one during GC. */
 if(!terminal||!memcmp(terminal->bytes+72,epoch,32)||now<g->observed||
  now-g->observed<ARX_GUARDIAN_V2_RETENTION_NS)return 0;
 return 1;
}
static int remove_generation(struct arx_guardian_v2_store *s,struct generation *g,struct arx_guardian_install_owner *owner)
{
 if(arx_guardian_install_retention_current(owner,s)||generation_current(s,g))return -1;
 int fd=arx_v2_os_generation(s->generations,g->id,0),ok=0;
 if(fd<3)goto done;
 if(g->bytes[3]=='P'&&(arx_guardian_install_retention_current(owner,s)||arx_v2_os_unlink(fd,ARXV2_BUNDLE)||
  arx_guardian_install_retention_current(owner,s)||arx_v2_os_unlink(fd,ARXV2_INPUT)))goto done;
 if(arx_guardian_install_retention_current(owner,s)||arx_v2_os_unlink(fd,ARXV2_MANIFEST)||
  arx_guardian_commit_directory_sync(fd)||arx_guardian_install_retention_current(owner,s)||
  arx_v2_os_rmdir(s->generations,g->id)||arx_guardian_commit_directory_sync(s->generations)||
  arx_guardian_install_retention_current(owner,s))goto done;
 ok=1;
done:if(close_known(s,fd))ok=0;if(!ok)return bad(s);
 g->removed=1;s->charge-=g->charge;return 0;
}
int arx_guardian_v2_retire_eligible(struct arx_guardian_v2_store *s,struct arx_guardian_install_owner *owner)
{
 struct arx_guardian_v2_selection current;uint64_t now;
 if(!valid(s)||s->active||boot_incomplete(s)||arx_guardian_install_retention_current(owner,s)||arx_guardian_v2_selected(s,&current)||unknown_job(s)||
  current.kind=='P'||arx_guardian_clock(&now)||now<s->last)return -1;
 s->last=now;
 for(unsigned i=0;i<s->count;i++)s->inventory[i].marked=0;
#ifdef ARX_COMMISSIONED_BOOT
 /* Until there is a durable authenticated compaction checkpoint, preserve
  * the complete commissioned chain. The existing capacity checks still apply. */
 if (commissioned_history(s,find(s,current.generation_digest),1)) return bad(s);
#endif
 mark(s,current.generation_digest);mark(s,current.manifest+272);mark(s,current.manifest+496);
 if(current.kind=='B')mark(s,current.manifest+240);
 for(unsigned i=0;i<s->count;i++) {
  struct generation *g=&s->inventory[i];if(g->removed)continue;
  if(g->material&&!g->material->closed)g->marked=1;
  if(g->bytes[3]=='P'&&!job_terminal(s,g)){g->marked=1;mark(s,g->bytes+464);}
 }
 /* A retained material/replay registration must stay known resolved. Preserve
  * its unique terminal provenance, without following obsolete previous material.
  * unknown_job above refuses the entire collection before any ambiguous cut. */
 for(unsigned i=0;i<s->count;i++) {
  struct generation *g=&s->inventory[i];if(g->removed||g->bytes[3]!='P')continue;
  if(g->marked||!memcmp(g->bytes+72,current.epoch,32)) {
   struct generation *terminal=job_terminal(s,g);if(!terminal)return -1;terminal->marked=1;
  }
 }
 /* Terminal first, then its unreferenced pending material. No recursion through
  * expired audit-only predecessors. Every exact deletion is separately guarded. */
 for(unsigned pass=0;pass<2;pass++)for(unsigned i=0;i<s->count;i++) {
  struct generation *g=&s->inventory[i];
  if((g->bytes[3]=='T')!=(pass==0)||!eligible(s,g,now,current.epoch))continue;
  if(remove_generation(s,g,owner))return -1;
 }
 for(unsigned i=0;i<s->confirm_count;i++) {
  struct confirmation *c=&s->confirm[i];if(c->removed)continue;int referenced=0,terminal_known=0;
  for(unsigned j=0;j<s->count;j++) {
   struct generation *g=&s->inventory[j];
   if(!g->removed&&!memcmp(g->bytes+432,c->digest,32))referenced=1;
   if(g->bytes[3]=='T'&&!memcmp(g->bytes+112,c->job,32))terminal_known=1;
  }
  if(referenced||!terminal_known||!memcmp(c->bytes+40,current.epoch,32)||now<s->opened||now-s->opened<ARX_GUARDIAN_V2_RETENTION_NS)continue;
  struct arx_guardian_store_metadata info,opened,after;unsigned char bytes[256];int fd=-1,known=0;
  if(arx_guardian_install_retention_current(owner,s)||arx_v2_os_confirmation_stat(s->confirmations,c->job,&info)||
   !file(&info,256,s->directory.device))return bad(s);
  fd=arx_v2_os_confirmation(s->confirmations,c->job,0);
  if(fd>=3&&!arx_guardian_store_stat(fd,&opened)&&same(&info,&opened)&&!read_fd(fd,bytes,256)&&
   !memcmp(bytes,c->bytes,256)&&!arx_guardian_store_stat(fd,&after)&&same(&opened,&after)&&
   !arx_v2_os_confirmation_stat(s->confirmations,c->job,&after)&&same(&info,&after))known=1;
  if(close_known(s,fd)||!known||arx_guardian_install_retention_current(owner,s)||
   arx_v2_os_unlink_confirmation(s->confirmations,c->job)||
   arx_guardian_commit_directory_sync(s->confirmations)||arx_guardian_install_retention_current(owner,s))return bad(s);
  c->removed=1;s->charge-=256;
 }
 return arx_guardian_v2_current(s)||arx_guardian_install_retention_current(owner,s)?-1:0;
}
