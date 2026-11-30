/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual V2 store body, with every product OS/clock/hash/owner boundary
 * intercepted. Only retained public fixed literal files are read on this host.
 * No product paths, child processes, credentials, PF or native operations. */
#include "../store-v2.h"
#include "../store-v2-platform.h"
#include "../admission.h"
#include "../platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"v2 boundary line %d: %s\n",__LINE__,#x);exit(1);}}while(0)
#define BYTES 12000
struct literal {char name[128];unsigned char bytes[BYTES],hash[32];size_t size;};
static struct literal literals[40];static unsigned literal_count;
struct node {int parent,removed;char name[65];unsigned char bytes[BYTES];struct arx_guardian_store_metadata info;};
static struct node nodes[100];static unsigned node_count;
struct descriptor {int node,closed,attempted;};
static struct descriptor descriptors[16000];static int nextfd=4;
struct scan {int parent;unsigned cursor;};
static struct arx_guardian_store_owner directory={{-1,-1,-1,3},ARX_GUARDIAN_STORE_OPEN};
static int root,genroot,confroot,calls,writes,removes,renames,closed_gate;
static int short_write,corrupt_read,close_fail,sync_fail,rename_error,low_file,deny_retention,scan_fail,low_scan;
static int corrupt_written,short_written,close_written,space_fail;static unsigned fault_floor;
static uint64_t now=UINT64_C(1000000000);
static const struct arx_guardian_v2_pending *known_pending;
static const char *jobprefix="job1";
static int compiler_selected;
static struct arx_guardian_install_owner *install=(void *)&directory;
static struct arx_guardian_lan_owner *lan=(void *)&nodes;
static void decodehex(const char *text,unsigned char out[32])
{for(unsigned i=0;i<32;i++){unsigned v;CHECK(sscanf(text+2*i,"%2x",&v)==1);out[i]=(unsigned char)v;}}
static void hex(const unsigned char in[32],char out[65])
{static const char h[]="0123456789abcdef";for(unsigned i=0;i<32;i++){out[2*i]=h[in[i]>>4];out[2*i+1]=h[in[i]&15];}out[64]=0;}
static unsigned u32(const unsigned char *p)
{return ((unsigned)p[0]<<24)|((unsigned)p[1]<<16)|((unsigned)p[2]<<8)|p[3];}
static struct literal *lit(const char *name)
{for(unsigned i=0;i<literal_count;i++)if(!strcmp(literals[i].name,name))return &literals[i];CHECK(0);return NULL;}
static struct literal *v2(const char *name)
{char path[128];CHECK(snprintf(path,sizeof(path),"native/guardian/tests/testdata/v2/%s.bin",name)>0);return lit(path);}
static void load(void)
{
 FILE *index=fopen("native/guardian/tests/testdata/v2/index.txt","r");CHECK(index);
 char path[128],digest[65];
 while(fscanf(index,"%127s %64s",path,digest)==2){CHECK(literal_count<40);struct literal *l=&literals[literal_count++];
  strcpy(l->name,path);decodehex(digest,l->hash);FILE *f=fopen(path,"rb");CHECK(f);
  l->size=fread(l->bytes,1,BYTES,f);CHECK(!ferror(f)&&fgetc(f)==EOF&&!fclose(f));}
 CHECK(feof(index)&&!fclose(index)&&literal_count==37);
}
static struct literal *initial(void){return lit("internal/policycompiler/testdata/initial-baseline.bin");}
static struct literal *candidate(void){return lit("native/guardian/tests/testdata/pending-candidate.bin");}
static struct literal *verifier(void){return lit("internal/adminverifier/testdata/enrollment.bin");}
static void touch(int n)
{nodes[n].info.ctime_nanoseconds++;nodes[n].info.mtime_nanoseconds++;}
static int child(int parent,const char *name)
{for(unsigned i=0;i<node_count;i++)if(!nodes[i].removed&&nodes[i].parent==parent&&!strcmp(nodes[i].name,name))return (int)i;return -1;}
static int add(int parent,const char *name,int isdir,const unsigned char *bytes,size_t size)
{
 CHECK(node_count<100&&size<=BYTES&&child(parent,name)<0);int n=(int)node_count++;
 nodes[n].parent=parent;strcpy(nodes[n].name,name);nodes[n].info=(struct arx_guardian_store_metadata){
  .kind=isdir?ARX_GUARDIAN_STORE_DIRECTORY:ARX_GUARDIAN_STORE_REGULAR,.mode=isdir?0700:0600,
  .device=1,.inode=(uint64_t)n+100,.size=size,.links=isdir?2:1};
 if(size)memcpy(nodes[n].bytes,bytes,size);if(parent>=0)touch(parent);return n;
}
static int tag(int fd)
{CHECK(fd>=0&&fd<nextfd&&descriptors[fd].node>=0&&!descriptors[fd].closed&&!descriptors[fd].attempted);return descriptors[fd].node;}
static int open_node(int node)
{calls++;CHECK(node>=0&&!nodes[node].removed&&nextfd<16000);int fd=nextfd++;descriptors[fd].node=node;return fd;}
static const char *leafname(enum arx_v2_leaf leaf)
{static const char *names[]={"format.record","enrollment.record","initial.baseline","administrator.verifier","current.record","current.pending","manifest","bundle","input","initial.input"};CHECK((unsigned)leaf<10);return names[leaf];}
static void setup(void)
{
 for(unsigned i=0;i<16000;i++)descriptors[i].node=-1;
 root=add(-1,"root",1,NULL,0);descriptors[3].node=root;
 genroot=add(root,"generations",1,NULL,0);confroot=add(root,"confirmations",1,NULL,0);
 add(root,"format.record",0,(const unsigned char *)"ARXST02\n",8);
 add(root,"enrollment.record",0,v2("enrollment")->bytes,512);
 add(root,"administrator.verifier",0,verifier()->bytes,104);
 add(root,"initial.baseline",0,initial()->bytes,initial()->size);
 size_t off=24+(size_t)u32(initial()->bytes+8)+u32(initial()->bytes+12);
 add(root,"initial.input",0,initial()->bytes+off,u32(initial()->bytes+16));
 char name[65];hex(v2("initial-boot")->hash,name);int g=add(genroot,name,1,NULL,0);
 add(g,"manifest",0,v2("initial-boot")->bytes,1536);
 add(root,"current.record",0,v2("initial-boot-selector")->bytes,160);
 fault_floor=node_count;
}
static void preload(const char *name,struct literal *frame)
{
 char id[65];struct literal *m=v2(name);hex(m->hash,id);int g=add(genroot,id,1,NULL,0);
 add(g,"manifest",0,m->bytes,1536);
 if(frame){add(g,"bundle",0,frame->bytes,frame->size);size_t off=24+(size_t)u32(frame->bytes+8)+u32(frame->bytes+12);add(g,"input",0,frame->bytes+off,u32(frame->bytes+16));}
}
static void preload_confirmation(const char *name)
{struct literal *l=v2(name);char id[65];hex(l->bytes+80,id);add(confroot,id,0,l->bytes,256);}
int arx_guardian_installed_admission(void){return closed_gate?-1:0;}
int arx_guardian_boot_admission(void){return closed_gate?-1:0;}
int arx_guardian_clock(uint64_t *out){calls++;*out=now;return 0;}
int arx_guardian_store_stat(int fd,struct arx_guardian_store_metadata *out)
{calls++;*out=nodes[tag(fd)].info;return 0;}
int arx_guardian_store_close(int fd)
{calls++;int n=tag(fd);descriptors[fd].attempted=1;
 if(close_fail||(close_written&&(unsigned)n>=fault_floor&&nodes[n].info.kind==ARX_GUARDIAN_STORE_REGULAR&&nodes[n].info.size)){
  close_fail=close_written=0;return -1;}descriptors[fd].closed=1;return 0;}
ssize_t arx_guardian_initial_read(int fd,unsigned char *out,size_t count,size_t offset)
{
 calls++;int n=tag(fd);CHECK(count&&count<=4096&&offset<=nodes[n].info.size&&count<=nodes[n].info.size-offset);
 memcpy(out,nodes[n].bytes+offset,count);
 if(corrupt_read||(corrupt_written&&(unsigned)n>=fault_floor&&nodes[n].info.size)){
  corrupt_read=corrupt_written=0;out[0]^=1;}
 if(short_written&&(unsigned)n>=fault_floor&&nodes[n].info.size){short_written=0;return (ssize_t)count-1;}
 return (ssize_t)count;
}
ssize_t arx_guardian_initial_write(int fd,const unsigned char *bytes,size_t count)
{
 calls++;writes++;int n=tag(fd);CHECK(count<=BYTES&&!nodes[n].info.size);
 if(short_write){short_write=0;count--;}memcpy(nodes[n].bytes,bytes,count);nodes[n].info.size=count;touch(n);return (ssize_t)count;
}
int arx_guardian_commit_file_sync(int fd)
{calls++;(void)tag(fd);if(sync_fail){sync_fail=0;return -1;}return 0;}
int arx_guardian_commit_directory_sync(int fd)
{calls++;CHECK(nodes[tag(fd)].info.kind==ARX_GUARDIAN_STORE_DIRECTORY);if(sync_fail){sync_fail=0;return -1;}return 0;}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash kind,const unsigned char *bytes,size_t count,unsigned char *out)
{
 calls++;
 if(kind==ARX_GUARDIAN_INITIAL_POLICY_HASH){struct literal *l[2]={initial(),candidate()};
  for(unsigned i=0;i<2;i++)if(count==u32(l[i]->bytes+8)&&!memcmp(bytes,l[i]->bytes+24,count)){
   memcpy(out,i?v2("job1-pending")->bytes+544+176:v2("enrollment")->bytes+40+176,32);return 0;}
  return -1;}
 CHECK(kind==ARX_GUARDIAN_INITIAL_BUNDLE_HASH);
 for(unsigned i=0;i<literal_count;i++)if(literals[i].size==count&&!memcmp(literals[i].bytes,bytes,count)){memcpy(out,literals[i].hash,32);return 0;}
 fprintf(stderr,"unknown independent digest input length %zu\n",count);return -1;
}
int arx_v2_os_area(int fd,enum arx_v2_area area)
{CHECK(tag(fd)==root);return open_node(area==ARXV2_GENERATIONS?genroot:confroot);}
int arx_v2_os_area_stat(int fd,enum arx_v2_area area,struct arx_guardian_store_metadata *out)
{calls++;CHECK(tag(fd)==root);*out=nodes[area==ARXV2_GENERATIONS?genroot:confroot].info;return 0;}
int arx_v2_os_generation(int fd,const unsigned char id[32],int create)
{CHECK(tag(fd)==genroot);char name[65];hex(id,name);int n=child(genroot,name);if(create){if(n>=0)return -1;n=add(genroot,name,1,NULL,0);}return n<0?-1:open_node(n);}
int arx_v2_os_generation_stat(int fd,const unsigned char id[32],struct arx_guardian_store_metadata *out)
{calls++;CHECK(tag(fd)==genroot);char name[65];hex(id,name);int n=child(genroot,name);if(n<0)return -1;*out=nodes[n].info;return 0;}
int arx_v2_os_leaf(int fd,enum arx_v2_leaf leaf,int create)
{int p=tag(fd),n=child(p,leafname(leaf));if(create){if(n>=0)return -1;n=add(p,leafname(leaf),0,NULL,0);}if(n<0)return -1;
 if(low_file&&create){low_file=0;descriptors[2].node=n;calls++;return 2;}return open_node(n);}
int arx_v2_os_leaf_stat(int fd,enum arx_v2_leaf leaf,struct arx_guardian_store_metadata *out)
{calls++;int n=child(tag(fd),leafname(leaf));if(n<0)return -1;*out=nodes[n].info;return 0;}
int arx_v2_os_confirmation(int fd,const unsigned char job[32],int create)
{CHECK(tag(fd)==confroot);char name[65];hex(job,name);int n=child(confroot,name);if(create){if(n>=0)return -1;n=add(confroot,name,0,NULL,0);}return n<0?-1:open_node(n);}
int arx_v2_os_confirmation_stat(int fd,const unsigned char job[32],struct arx_guardian_store_metadata *out)
{calls++;CHECK(tag(fd)==confroot);char name[65];hex(job,name);int n=child(confroot,name);if(n<0)return -1;*out=nodes[n].info;return 0;}
int arx_v2_os_publish(int fd)
{calls++;renames++;CHECK(tag(fd)==root);int old=child(root,"current.record"),fresh=child(root,"current.pending");CHECK(old>=0&&fresh>=0);nodes[old].removed=1;strcpy(nodes[fresh].name,"current.record");touch(root);return rename_error?-1:0;}
int arx_v2_os_space(int fd,uint64_t reserve)
{calls++;CHECK(tag(fd)==root&&reserve<=ARX_GUARDIAN_V2_BYTES_MAX);return space_fail?-1:0;}
int arx_v2_os_scan(int fd,struct arx_v2_scan *out)
{if(low_scan){low_scan=0;out->fd=2;out->directory=NULL;descriptors[2].node=tag(fd);calls++;return -1;}
 struct scan *p=calloc(1,sizeof(*p));CHECK(p);p->parent=tag(fd);out->directory=p;out->fd=open_node(p->parent);out->close_attempted=0;return 0;}
int arx_v2_os_next(struct arx_v2_scan *s,char name[65])
{calls++;struct scan *p=s->directory;CHECK(p&&!s->close_attempted);while(p->cursor<node_count){unsigned n=p->cursor++;if(!nodes[n].removed&&nodes[n].parent==p->parent){strcpy(name,nodes[n].name);return 1;}}return 0;}
int arx_v2_os_scan_close(struct arx_v2_scan *s)
{CHECK(!s->close_attempted);s->close_attempted=1;if(scan_fail){scan_fail=0;return -1;}int r=arx_guardian_store_close(s->fd);if(!r){free(s->directory);s->directory=NULL;s->fd=-1;}return r;}
int arx_v2_os_unlink(int fd,enum arx_v2_leaf leaf)
{calls++;removes++;int p=tag(fd),n=child(p,leafname(leaf));CHECK(n>=0);nodes[n].removed=1;touch(p);return 0;}
int arx_v2_os_unlink_confirmation(int fd,const unsigned char job[32])
{calls++;removes++;CHECK(tag(fd)==confroot);char name[65];hex(job,name);int n=child(confroot,name);CHECK(n>=0);nodes[n].removed=1;touch(confroot);return 0;}
int arx_v2_os_rmdir(int fd,const unsigned char id[32])
{calls++;removes++;CHECK(tag(fd)==genroot);char name[65];hex(id,name);int n=child(genroot,name);CHECK(n>=0);for(unsigned i=0;i<node_count;i++)CHECK(nodes[i].removed||nodes[i].parent!=n);nodes[n].removed=1;touch(genroot);return 0;}
int arx_guardian_compiler_attempt_current(const struct arx_guardian_compiler_attempt *p)
{calls++;return p==(const void *)(uintptr_t)compiler_selected?0:-1;}
const unsigned char *arx_guardian_compiler_attempt_output(const struct arx_guardian_compiler_attempt *p,size_t *size)
{CHECK(!arx_guardian_compiler_attempt_current(p));struct literal *l=compiler_selected==1?candidate():initial();*size=l->size;return l->bytes;}
int arx_guardian_install_retention_current(struct arx_guardian_install_owner *p,struct arx_guardian_v2_store *s)
{calls++;CHECK(s);return p==install&&!deny_retention?0:-1;}
int arx_guardian_install_material_retired(struct arx_guardian_install_owner *p,const struct arx_guardian_v2_material *m)
{calls++;CHECK(m);return p==install?0:-1;}
int arx_guardian_install_store_retired(struct arx_guardian_install_owner *p,struct arx_guardian_v2_store *s)
{calls++;CHECK(s);return p==install&&!deny_retention&&!arx_guardian_v2_store_same(s,&directory)?0:-1;}
int arx_guardian_lan_confirmation_data(struct arx_guardian_lan_owner *l,const struct arx_guardian_v2_pending *p,struct arx_guardian_v2_confirmation_data *out)
{calls++;CHECK(l==lan&&p==known_pending);char name[64];snprintf(name,sizeof(name),"%s-bootstrap",jobprefix);memcpy(out->bootstrap,v2(name)->bytes,528);snprintf(name,sizeof(name),"%s-result",jobprefix);memcpy(out->result,v2(name)->bytes,41);memcpy(out->nonce,out->bootstrap+8,32);return 0;}
static struct arx_guardian_v2_apply_binding binding(const char *prefix)
{
 char name[64];snprintf(name,sizeof(name),"%s-pending",prefix);const unsigned char *b=v2(name)->bytes;
 struct arx_guardian_v2_apply_binding x;
 memcpy(x.principal,b+144,32);memcpy(x.operation,b+176,32);memcpy(x.request,b+208,32);
 memcpy(x.plan,b+1280,32);memcpy(x.job,b+112,32);memcpy(x.request_id,b+1312,32);memcpy(x.commit,b+544+336,32);
 memcpy(x.key_digest,b+1344,32);memcpy(x.expected_selector_digest,b+1376,32);memcpy(x.action_digest,b+1408,32);memcpy(x.candidate_bundle,b+1440,32);return x;
}
static void matches(struct arx_guardian_v2_store *s,const char *name)
{
 struct arx_guardian_v2_selection selected;CHECK(!arx_guardian_v2_selected(s,&selected));
 CHECK(!memcmp(selected.manifest,v2(name)->bytes,1536));char path[64];snprintf(path,sizeof(path),"%s-selector",name);
 CHECK(!memcmp(selected.selector,v2(path)->bytes,160)&&!memcmp(selected.selector_digest,v2(path)->hash,32));
}
static const struct arx_guardian_v2_pending *prepare(struct arx_guardian_v2_store *s,const char *prefix,int image)
{
 compiler_selected=image;struct arx_guardian_v2_apply_binding b=binding(prefix);
 const struct arx_guardian_v2_pending *p=arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)image,&b);CHECK(p);
 struct arx_guardian_v2_selection out;struct arx_guardian_v2_apply_binding again;char name[64];
 CHECK(!arx_guardian_v2_pending_selected(p,&out));snprintf(name,sizeof(name),"%s-pending",prefix);CHECK(!memcmp(out.manifest,v2(name)->bytes,1536));
 CHECK(!arx_guardian_v2_pending_binding(p,&again)&&!memcmp(&b,&again,sizeof(b)));
 CHECK(!arx_guardian_v2_pending_publish(p));matches(s,name);return p;
}
static void finish(struct arx_guardian_v2_store *s,const struct arx_guardian_v2_pending *p,const char *name,int recovered)
{
 const struct arx_guardian_v2_terminal *t;
 known_pending=p;
 if(recovered){unsigned char commit[32];memcpy(commit,v2(name)->bytes+368,32);t=arx_guardian_v2_recover_prepare(p,commit);}
 else t=arx_guardian_v2_confirm_prepare(p,lan);
 CHECK(t);CHECK(!arx_guardian_v2_terminal_file_sync(t));CHECK(!arx_guardian_v2_terminal_publish(t));
 CHECK(!arx_guardian_v2_terminal_directory_sync(t));CHECK(!arx_guardian_v2_terminal_verify(t));matches(s,name);
 CHECK(!arx_guardian_v2_terminal_finish(t,install));
}
static void spent(struct arx_guardian_v2_store *s)
{int old=calls;CHECK(arx_guardian_v2_current(s)==-1&&calls==old);}
#ifdef ARX_V2_PRIVATE_FIXTURE
/* Only the standalone private regression build includes this body. The joint
 * install consumer fixture keeps its separate production store translation unit.
 * No test-only production symbol or public constructor is introduced. */
#define u32 store_v2_private_u32
#include "../store-v2.c"
#undef u32
#endif
int main(int argc,char **argv)
{
 CHECK(argc==2);load();setup();const char *mode=argv[1];
 if(!strcmp(mode,"closed")){closed_gate=1;CHECK(!arx_guardian_v2_store_open(&directory)&&!calls);return 0;}
 if(!strcmp(mode,"bad-format")||!strcmp(mode,"begin-partial"))nodes[child(root,"format.record")].bytes[0]^=1;
 if(!strcmp(mode,"bad-enrollment"))nodes[child(root,"enrollment.record")].bytes[40]^=1;
 if(!strcmp(mode,"bad-selector"))nodes[child(root,"current.record")].bytes[88]^=1;
 if(!strcmp(mode,"bad-mode"))nodes[child(root,"administrator.verifier")].info.mode=0644;
 if(!strcmp(mode,"scan-close"))scan_fail=1;
 if(!strcmp(mode,"scan-low-fd"))low_scan=1;
 if(!strcmp(mode,"orphan-pending"))preload("job1-pending",candidate());
 if(!strcmp(mode,"orphan-terminal")){preload("job1-confirmed",NULL);preload_confirmation("job1-confirmation");}
 if(!strcmp(mode,"retention-eligible")||!strcmp(mode,"retention-preserve-unknown")||!strncmp(mode,"commissioned-",13)){
  preload("job1-pending",candidate());preload("job1-confirmed",NULL);preload_confirmation("job1-confirmation");
  preload("job2-cc-pending",initial());preload("job2-cc-confirmed",NULL);preload_confirmation("job2-cc-confirmation");preload("later-boot",NULL);
  memcpy(nodes[child(root,"current.record")].bytes,v2("later-boot-selector")->bytes,160);
 }
 if(!strcmp(mode,"retention-selected-old")||!strcmp(mode,"retention-duplicate")){
  preload("job1-pending",candidate());preload("job1-confirmed",NULL);preload_confirmation("job1-confirmation");
  if(!strcmp(mode,"retention-duplicate"))preload("job1-recovered",NULL);
  preload("job2-cc-pending",initial());preload("job2-cr-recovered",NULL);preload("later-cr-boot",NULL);
  memcpy(nodes[child(root,"current.record")].bytes,v2("later-cr-boot-selector")->bytes,160);
 }
 struct arx_guardian_v2_store *s=NULL;
 int opened=arx_guardian_v2_store_begin(&directory,&s);
 if(!strcmp(mode,"begin-partial")){CHECK(opened==-1&&s);spent(s);return 0;}
 if(!strncmp(mode,"bad-",4)||!strcmp(mode,"scan-close")||!strcmp(mode,"scan-low-fd")||!strcmp(mode,"orphan-terminal")){
  CHECK(opened==-1&&s&&!writes&&!removes);
  if(!strcmp(mode,"scan-low-fd")){CHECK(descriptors[2].node==genroot&&!descriptors[2].attempted&&!descriptors[2].closed);}
  return 0;}
 CHECK(!opened&&s);
#if defined(ARX_COMMISSIONED_BOOT) && defined(ARX_V2_PRIVATE_FIXTURE)
 if (!strncmp(mode,"commissioned-",13)) {
  struct generation *tip=find(s,v2("later-boot")->hash);
  CHECK(tip);
  if (!strcmp(mode,"commissioned-stale")) tip=find(s,v2("job1-confirmed")->hash);
  int accepted=!strcmp(mode,"commissioned-valid");
  CHECK((commissioned_history(s,tip,0)==0)==accepted);
  if (accepted) {
   now+=ARX_GUARDIAN_V2_RETENTION_NS;
   CHECK(!arx_guardian_v2_retire_eligible(s,install)&&!removes);
   CHECK(!commissioned_history(s,tip,0));
  }
  return 0;
 }
#endif
 if(!strcmp(mode,"retention-selected-old")||!strcmp(mode,"retention-duplicate")){
  matches(s,"later-cr-boot");now+=ARX_GUARDIAN_V2_RETENTION_NS;int result=arx_guardian_v2_retire_eligible(s,install);
  struct arx_guardian_v2_apply_binding next=binding("job3-after-cr-boot");compiler_selected=2;
  if(!strcmp(mode,"retention-duplicate")){
   CHECK(result==-1&&!removes);int before=writes;CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)2,&next)&&writes==before);return 0;}
  CHECK(!result);char id[65];hex(v2("job1-confirmed")->hash,id);CHECK(child(genroot,id)>=0);
  hex(v2("job1-pending")->hash,id);CHECK(child(genroot,id)>=0);matches(s,"later-cr-boot");
  prepare(s,"job3-after-cr-boot",2);return 0;
 }
 if(!strcmp(mode,"retention-eligible")||!strcmp(mode,"retention-preserve-unknown")){
  matches(s,"later-boot");now+=ARX_GUARDIAN_V2_RETENTION_NS-1;CHECK(!arx_guardian_v2_retire_eligible(s,install)&&!removes);
  if(!strcmp(mode,"retention-preserve-unknown")){deny_retention=1;now++;CHECK(arx_guardian_v2_retire_eligible(s,install)==-1&&!removes);return 0;}
  now++;CHECK(!arx_guardian_v2_retire_eligible(s,install)&&removes);matches(s,"later-boot");
  char id[65];hex(v2("job1-pending")->hash,id);CHECK(child(genroot,id)<0);hex(v2("job1-confirmed")->hash,id);CHECK(child(genroot,id)<0);
  hex(v2("job2-cc-confirmed")->hash,id);CHECK(child(genroot,id)>=0);
  hex(v2("job2-cc-pending")->hash,id);CHECK(child(genroot,id)>=0);hex(v2("job1-confirmation")->bytes+80,id);CHECK(child(confroot,id)<0);
  hex(v2("job2-cc-confirmation")->bytes+80,id);CHECK(child(confroot,id)>=0);return 0;
 }
 matches(s,"initial-boot");unsigned char e[512];CHECK(!arx_guardian_v2_enrollment(s,e)&&!memcmp(e,v2("enrollment")->bytes,512));
#ifdef ARX_V2_PRIVATE_FIXTURE
 if(!strcmp(mode,"cached-revision")||!strcmp(mode,"cached-bundle")){
  unsigned char zero[32]={0},revision[32],bundle[32];
  memcpy(revision,v2("enrollment")->bytes+40+176,32);memcpy(bundle,initial()->hash,32);
  CHECK(material_open(s,zero,revision,bundle,initial()->size)==s->initial);
  if(!strcmp(mode,"cached-revision"))revision[0]^=1;else bundle[0]^=1;
  int before=calls;CHECK(!material_open(s,zero,revision,bundle,initial()->size)&&calls==before);spent(s);return 0;}
#endif
 CHECK(!arx_guardian_v2_store_same(s,&directory));struct arx_guardian_store_owner other=directory;CHECK(arx_guardian_v2_store_same(s,&other)==-1);
 if(!strcmp(mode,"initial"))return 0;
 if(!strcmp(mode,"release")||!strcmp(mode,"release-unknown")){
  close_fail=!strcmp(mode,"release-unknown");int fail=close_fail;
  CHECK(arx_guardian_v2_store_release(s,install)==(fail?-1:0));
  CHECK(!descriptors[3].closed&&!descriptors[3].attempted);int before=calls;
  CHECK(arx_guardian_v2_store_release(s,install)==-1&&calls==before);return 0;}
 struct arx_guardian_v2_apply_binding b=binding("job1");compiler_selected=1;
 if(!strcmp(mode,"full-space")){space_fail=1;CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b)&&!writes);CHECK(!arx_guardian_v2_current(s));return 0;}
 if(!strcmp(mode,"orphan-pending")){
  b.job[0]^=1;b.request_id[0]^=1;b.key_digest[0]^=1;
  CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b)&&!writes);CHECK(!arx_guardian_v2_current(s));return 0;}
 if(!strcmp(mode,"stale"))b.expected_selector_digest[0]^=1;
 if(!strcmp(mode,"wrong-principal"))b.principal[0]^=1;
 if(!strcmp(mode,"alias-id"))memcpy(b.commit,b.job,32);
 if(!strcmp(mode,"root-commit-reuse"))memcpy(b.commit,v2("enrollment")->bytes+40+336,32);
 if(!strcmp(mode,"wrong-candidate"))b.candidate_bundle[0]^=1;
 if(!strcmp(mode,"stale")||!strcmp(mode,"wrong-principal")||!strcmp(mode,"alias-id")||!strcmp(mode,"wrong-candidate")||!strcmp(mode,"root-commit-reuse")){
  CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b)&&!writes);CHECK(!arx_guardian_v2_current(s));return 0;}
 if(!strcmp(mode,"short-write"))short_write=1;
 if(!strcmp(mode,"readback-corrupt"))corrupt_written=1;
 if(!strcmp(mode,"readback-short"))short_written=1;
 if(!strcmp(mode,"written-close-unknown"))close_written=1;
 if(!strcmp(mode,"close-unknown"))close_fail=1;
 if(!strcmp(mode,"sync-unknown"))sync_fail=1;
 if(!strcmp(mode,"low-fd"))low_file=1;
 if(!strcmp(mode,"short-write")||!strcmp(mode,"readback-corrupt")||!strcmp(mode,"readback-short")||
  !strcmp(mode,"written-close-unknown")||!strcmp(mode,"close-unknown")||!strcmp(mode,"sync-unknown")||!strcmp(mode,"low-fd")){
  CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b));spent(s);int w=writes;CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b)&&writes==w);return 0;}
 if(!strcmp(mode,"rename-ambiguous")){
  const struct arx_guardian_v2_pending *p=arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&b);CHECK(p);rename_error=1;
  CHECK(arx_guardian_v2_pending_publish(p)==-1&&renames==1);CHECK(!memcmp(nodes[child(root,"current.record")].bytes,v2("job1-pending-selector")->bytes,160));spent(s);return 0;}
 if(!strcmp(mode,"material-drift")){
  const struct arx_guardian_v2_material *m=arx_guardian_v2_selected_material(s);CHECK(m);touch(child(root,"initial.input"));CHECK(arx_guardian_v2_material_current(m)==-1);spent(s);return 0;}
 if(!strcmp(mode,"area-drift")){nodes[genroot].info.inode++;CHECK(arx_guardian_v2_current(s)==-1);spent(s);return 0;}
 const struct arx_guardian_v2_pending *p=prepare(s,"job1",1);
 if(!strcmp(mode,"generation-drift")){
  char name[65];hex(v2("job1-pending")->hash,name);nodes[child(genroot,name)].info.inode++;CHECK(!arx_guardian_v2_pending_material(p,ARX_GUARDIAN_V2_CANDIDATE));spent(s);return 0;}
 if(!strncmp(mode,"terminal-",9)){
  known_pending=p;const struct arx_guardian_v2_terminal *t=arx_guardian_v2_confirm_prepare(p,lan);CHECK(t);fault_floor=node_count;
  if(!strcmp(mode,"terminal-sync"))sync_fail=1;
  if(!strcmp(mode,"terminal-short"))short_write=1;
  if(!strcmp(mode,"terminal-readback"))corrupt_written=1;
  if(!strcmp(mode,"terminal-close"))close_written=1;
  if(!strcmp(mode,"terminal-rename")){
   CHECK(!arx_guardian_v2_terminal_file_sync(t));rename_error=1;CHECK(arx_guardian_v2_terminal_publish(t)==-1&&renames==2);spent(s);return 0;}
  if(!strcmp(mode,"terminal-dir-sync")){
   CHECK(!arx_guardian_v2_terminal_file_sync(t)&&!arx_guardian_v2_terminal_publish(t));sync_fail=1;
   CHECK(arx_guardian_v2_terminal_directory_sync(t)==-1);spent(s);return 0;}
  CHECK(arx_guardian_v2_terminal_file_sync(t)==-1);spent(s);return 0;}
 int first_recovered=!strcmp(mode,"rc")||!strcmp(mode,"reserved-commit-reuse");finish(s,p,first_recovered?"job1-recovered":"job1-confirmed",first_recovered);
 if(!strcmp(mode,"reserved-commit-reuse")){
  struct arx_guardian_v2_apply_binding next=binding("job2-rc");memcpy(next.commit,b.commit,32);int before=writes;
  CHECK(!arx_guardian_v2_pending_prepare(s,(const void *)(uintptr_t)1,&next)&&writes==before);CHECK(!arx_guardian_v2_current(s));return 0;}
 if(!strcmp(mode,"retention-denied")){deny_retention=1;CHECK(arx_guardian_v2_retire_eligible(s,install)==-1&&!removes);return 0;}
 if(!strcmp(mode,"retention-young")||!strcmp(mode,"retention-same-epoch")){
  now+=!strcmp(mode,"retention-young")?ARX_GUARDIAN_V2_RETENTION_NS-1:ARX_GUARDIAN_V2_RETENTION_NS;
  CHECK(!arx_guardian_v2_retire_eligible(s,install)&&!removes);return 0;}
 struct arx_guardian_v2_selection lookup;CHECK(arx_guardian_v2_lookup(s,&b,&lookup)==1);
 b.request[0]^=1;int w=writes;CHECK(arx_guardian_v2_lookup(s,&b,&lookup)==-1&&writes==w);
 if(!strcmp(mode,"replay"))return 0;
 if(!strcmp(mode,"cc")||!strcmp(mode,"cr")||!strcmp(mode,"rc")){
  jobprefix=first_recovered?"job2-rc":"job2-cc";now=UINT64_C(2000000000);p=prepare(s,jobprefix,first_recovered?1:2);
  finish(s,p,!strcmp(mode,"cr")?"job2-cr-recovered":first_recovered?"job2-rc-confirmed":"job2-cc-confirmed",!strcmp(mode,"cr"));
  CHECK(renames==4&&writes>8&&!removes);return 0;}
 CHECK(0);return 1;
}
