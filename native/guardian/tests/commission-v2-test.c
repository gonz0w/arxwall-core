/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual writer + actual V2 reader. Reuse only the fixed public-literal and
 * in-memory OS fixture; every product OS/target/compiler/hash boundary is fake. */
#define main store_fixture_unused
#define arx_guardian_initial_digest component_digest
#define arx_guardian_commit_file_sync component_file_sync
#define arx_guardian_commit_directory_sync component_directory_sync
#define arx_guardian_initial_write component_write
#define arx_guardian_store_close component_close
#define arx_v2_os_leaf component_leaf
#define arx_v2_os_generation component_generation
#include "store-v2-test.c"
#undef main
#undef arx_guardian_initial_digest
#undef arx_guardian_commit_file_sync
#undef arx_guardian_commit_directory_sync
#undef arx_guardian_initial_write
#undef arx_guardian_store_close
#undef arx_v2_os_leaf
#undef arx_v2_os_generation
#include "../commission-v2.h"
int arx_guardian_store_close(int);

static struct literal expected[4];
static struct arx_guardian_store_metadata synced[100];
static int file_synced[100],directory_synced[100],target=-1,target_parent=-1,target_reader=-1;
static int target_slot=-1,selected,commission_closed;
static const char *fault="none";
static const enum arx_v2_leaf slots[]={ARXV2_INITIAL,ARXV2_INITIAL_INPUT,ARXV2_VERIFIER,
 ARXV2_ENROLLMENT,ARXV2_FORMAT,ARXV2_MANIFEST,ARXV2_CURRENT};
static int equal(const struct arx_guardian_store_metadata *a,const struct arx_guardian_store_metadata *b)
{return a->inode==b->inode&&a->device==b->device&&a->size==b->size&&a->links==b->links&&
 a->ctime_nanoseconds==b->ctime_nanoseconds&&a->mtime_nanoseconds==b->mtime_nanoseconds;}
static void fresh(void)
{
 for(unsigned i=0;i<16000;i++)descriptors[i].node=-1;
 root=add(-1,"root",1,NULL,0);descriptors[3].node=root;genroot=confroot=-1;fault_floor=node_count;
 FILE *index=fopen("native/guardian/tests/testdata/commission-v2/index.txt","r");CHECK(index);
 char name[128],digest[65];unsigned i=0;
 while(fscanf(index,"%127s %64s",name,digest)==2){CHECK(i<4);struct literal *l=&expected[i++];strcpy(l->name,name);decodehex(digest,l->hash);
  FILE *f=fopen(name,"rb");CHECK(f);l->size=fread(l->bytes,1,BYTES,f);CHECK(!ferror(f)&&fgetc(f)==EOF&&!fclose(f));}
 CHECK(i==4&&feof(index)&&!fclose(index));
}
static struct literal *expect(const char *suffix)
{for(unsigned i=0;i<4;i++){const char *p=strrchr(expected[i].name,'/');if(p&&!strcmp(p+1,suffix))return &expected[i];}CHECK(0);return NULL;}
int arx_guardian_initial_digest(enum arx_guardian_initial_hash k,const unsigned char *b,size_t n,unsigned char *out)
{
 if(k==ARX_GUARDIAN_INITIAL_BUNDLE_HASH)for(unsigned i=0;i<4;i++)if(expected[i].size==n&&!memcmp(expected[i].bytes,b,n)){
  calls++;memcpy(out,expected[i].hash,32);return 0;}
 return component_digest(k,b,n,out);
}
#ifndef ARX_COMMISSION_V2_REAL_GATE
int arx_guardian_commission_admission(void){return commission_closed?-1:0;}
#endif
int arx_guardian_store_acquire(struct arx_guardian_store_owner *o)
{calls++;CHECK(o->phase==ARX_GUARDIAN_STORE_NEW&&o->descriptors[3]==-1);o->descriptors[3]=3;o->phase=ARX_GUARDIAN_STORE_OPEN;return 0;}
int arx_guardian_store_release(struct arx_guardian_store_owner *o)
{CHECK(o->phase==ARX_GUARDIAN_STORE_OPEN);o->phase=ARX_GUARDIAN_STORE_UNSAFE;if(arx_guardian_store_close(o->descriptors[3]))return -1;o->descriptors[3]=-1;o->phase=ARX_GUARDIAN_STORE_CLOSED;return 0;}
int arx_guardian_commit_file_sync(int fd)
{
 int n=tag(fd),r=component_file_sync(fd);
 if(!r){file_synced[n]=1;synced[n]=nodes[n].info;}return r;
}
int arx_guardian_commit_directory_sync(int fd)
{
 int n=tag(fd);
 if(selected&&!strcmp(fault,"directory-sync")&&n==target_parent){calls++;selected=0;return -1;}
 int r=component_directory_sync(fd);if(!r){directory_synced[n]=1;synced[n]=nodes[n].info;}return r;
}
ssize_t arx_guardian_initial_write(int fd,const unsigned char *b,size_t n)
{
 ssize_t result=component_write(fd,b,n);
 if(selected&&!strcmp(fault,"identity")&&tag(fd)==target){nodes[target].info.inode++;selected=0;}
 return result;
}
int arx_guardian_store_close(int fd)
{
 if(!strcmp(fault,"directory-close")&&tag(fd)!=root&&nodes[tag(fd)].info.kind==ARX_GUARDIAN_STORE_DIRECTORY)close_fail=1;
 if(selected&&!strcmp(fault,"reader-close")&&fd==target_reader){close_fail=1;selected=0;}
 return component_close(fd);
}
static void activate(int parent,enum arx_v2_leaf leaf,int fd)
{
 int slot=-1;for(unsigned i=0;i<7;i++)if(slots[i]==leaf)slot=(int)i;
 if(slot!=target_slot||target>=0)return;
 target=tag(fd);target_parent=tag(parent);selected=1;fault_floor=(unsigned)target;
 if(!strcmp(fault,"short-write"))short_write=1;
 if(!strcmp(fault,"readback"))corrupt_written=1;
 if(!strcmp(fault,"short-read"))short_written=1;
 if(!strcmp(fault,"file-sync"))sync_fail=1;
 if(!strcmp(fault,"writer-close"))close_written=1;
 if(!strcmp(fault,"mode"))nodes[target].info.mode=0644;
}
int arx_v2_os_leaf(int fd,enum arx_v2_leaf leaf,int create)
{
 int result=component_leaf(fd,leaf,create);
 if(result>=0&&create)activate(fd,leaf,result);
 if(result>=0&&!create&&selected&&leaf==slots[target_slot]&&tag(result)==target)target_reader=result;
 if(result>=0&&create&&!strcmp(fault,"low-file")&&target>=0&&tag(result)==target){descriptors[2]=descriptors[result];descriptors[result].closed=1;return 2;}
 return result;
}
int arx_v2_os_initial_leaf(int fd,enum arx_v2_leaf leaf)
{
 CHECK(tag(fd)==root&&leaf!=ARXV2_MANIFEST&&leaf!=ARXV2_BUNDLE&&leaf!=ARXV2_INPUT&&leaf!=ARXV2_SCRATCH);
 if(leaf==ARXV2_CURRENT){
  /* The current selector is never attempted before exact referenced file and
   * directory syncs and known retirement of every earlier writable handle. */
  for(unsigned i=0;i<node_count;i++)if(!nodes[i].removed&&i!=(unsigned)root){
   if(nodes[i].info.kind==ARX_GUARDIAN_STORE_REGULAR)CHECK(file_synced[i]&&equal(&synced[i],&nodes[i].info));
   else CHECK(directory_synced[i]&&equal(&synced[i],&nodes[i].info));}
  CHECK(directory_synced[root]&&equal(&synced[root],&nodes[root].info));
  for(int i=4;i<nextfd;i++)if(descriptors[i].node>=0&&nodes[descriptors[i].node].info.kind==ARX_GUARDIAN_STORE_REGULAR)CHECK(descriptors[i].closed);
  if(!strcmp(fault,"race-current"))add(root,"current.record",0,(const unsigned char *)"foreign",7);
  if(!strcmp(fault,"race-extra"))add(root,"foreign",0,(const unsigned char *)"foreign",7);
 }
 return arx_v2_os_leaf(fd,leaf,1);
}
int arx_v2_os_initial_area(int fd,enum arx_v2_area area)
{
 CHECK(tag(fd)==root);const char *name=area==ARXV2_GENERATIONS?"generations":"confirmations";
 if(child(root,name)>=0)return -1;int n=add(root,name,1,NULL,0);nodes[root].info.links++;
 if(area==ARXV2_GENERATIONS)genroot=n;else confroot=n;
 if(!strcmp(fault,"area-mode"))nodes[n].info.mode=0755;
 return open_node(n);
}
int arx_v2_os_generation(int fd,const unsigned char id[32],int create)
{
 int result=component_generation(fd,id,create);if(create&&result>=0)nodes[tag(fd)].info.links++;
 return result;
}
static void all_once(void)
{for(int i=0;i<nextfd;i++)if(descriptors[i].node>=0&&i!=3)CHECK(!descriptors[i].attempted||descriptors[i].closed||descriptors[i].attempted==1);}
static void accepted_by_reader(void)
{
 struct arx_guardian_store_owner boot={{-1,-1,-1,open_node(root)},ARX_GUARDIAN_STORE_OPEN};
 struct arx_guardian_v2_store *s=NULL;CHECK(!arx_guardian_v2_store_begin(&boot,&s)&&s);
 struct arx_guardian_v2_selection data;unsigned char enrollment[512];
 CHECK(!arx_guardian_v2_selected(s,&data)&&!memcmp(data.manifest,expect("initial-boot.bin")->bytes,1536)&&
  !memcmp(data.selector,expect("initial-selector.bin")->bytes,160)&&data.kind=='B'&&!data.sequence);
 CHECK(!arx_guardian_v2_enrollment(s,enrollment)&&!memcmp(enrollment,expect("enrollment.bin")->bytes,512));
 const struct arx_guardian_v2_material *m=arx_guardian_v2_selected_material(s);CHECK(m&&!arx_guardian_v2_material_current(m));
 CHECK(arx_guardian_v2_material_size(m)==initial()->size&&arx_guardian_v2_material_input(m)>=3);
}
int main(int argc,char **argv)
{
 CHECK(argc>=2);load();fresh();const char *mode=argv[1];
 struct arx_guardian_v2_commission_owner owner=ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;
 unsigned char instance[32],record[368],v[104];memset(instance,0x66,32);memcpy(record,v2("enrollment")->bytes+40,368);memcpy(v,verifier()->bytes,104);
 if(argc==3){target_slot=atoi(argv[2]);CHECK(target_slot>=0&&target_slot<7);fault=mode;}
 if(!strcmp(mode,"closed"))commission_closed=1;
 if(!strcmp(mode,"zero-instance"))memset(instance,0,32);
 if(!strcmp(mode,"wrong-record"))record[176]^=1;
 if(!strcmp(mode,"wrong-verifier"))v[40]^=1;
 if(!strcmp(mode,"dirty-owner"))owner.files[0].writer_close_attempted=1;
 if(!strcmp(mode,"nonempty"))add(root,"foreign",0,(const unsigned char *)"retain",6);
 if(!strcmp(mode,"legacy"))add(root,"authority.record",0,(const unsigned char *)"retain",6);
 if(!strcmp(mode,"scan-low"))low_scan=1;
 if(!strcmp(mode,"scan-unknown"))scan_fail=1;
 if(!strcmp(mode,"area-mode")||!strcmp(mode,"race-current")||!strcmp(mode,"race-extra")||!strcmp(mode,"directory-close"))fault=mode;
 int result=arx_guardian_v2_commission(&owner,instance,record,v,initial()->bytes,initial()->size);
 if(!strcmp(mode,"success")){
  CHECK(!result&&owner.phase==ARX_GUARDIAN_V2_COMMISSION_STORAGE_PREPARED&&!arx_guardian_v2_commission_retired(&owner));
  CHECK(writes==7&&!removes&&!renames);accepted_by_reader();return 0;
 }
 CHECK(result==-1&&!removes&&!renames);
 if(!strcmp(mode,"closed")||!strcmp(mode,"dirty-owner")){CHECK(!calls&&!writes);return 0;}
 CHECK(owner.phase==ARX_GUARDIAN_V2_COMMISSION_UNSAFE);all_once();
 int before=calls;CHECK(arx_guardian_v2_commission(&owner,instance,record,v,initial()->bytes,initial()->size)==-1&&calls==before);
 if(!strcmp(mode,"writer-close")||!strcmp(mode,"reader-close")||!strcmp(mode,"scan-unknown")||!strcmp(mode,"directory-close"))CHECK(arx_guardian_v2_commission_retired(&owner)==-1&&owner.directory.descriptors[3]==3);
 if(!strcmp(mode,"directory-close"))for(unsigned i=0;i<3;i++)CHECK(owner.directories[i].fd>=3&&owner.directories[i].close_attempted&&!owner.directories[i].closed);
 if(target_slot>=0&&target_slot<6)CHECK(child(root,"current.record")<0);
 if(!strcmp(mode,"zero-instance")||!strcmp(mode,"wrong-record")||!strcmp(mode,"wrong-verifier"))CHECK(!writes&&nextfd==4);
 if(!strcmp(mode,"nonempty")||!strcmp(mode,"legacy"))CHECK(!writes&&child(root,!strcmp(mode,"legacy")?"authority.record":"foreign")>=0);
 if(!strcmp(mode,"race-current"))CHECK(nodes[child(root,"current.record")].info.size==7);
 return 0;
}
