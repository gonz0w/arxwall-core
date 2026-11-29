/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual fixed dispatcher; existing public-literal/input/hash/path fixture.
 * The V2 writer boundary here checks exact arguments, never grants freshness or
 * native placement. Its actual body has a separate intercepted fixture. */
#define ARX_TEST_V2_DISPATCH 1
#define main legacy_fixture_main
#include "initial-test.c"
#undef main

static int v2_calls,v2_refuse;
int arx_guardian_v2_commission_available(const struct arx_guardian_v2_commission_owner *o)
{
 if(!o||o->phase!=ARX_GUARDIAN_V2_COMMISSION_NEW||o->directory.phase!=ARX_GUARDIAN_STORE_NEW)return -1;
 for(unsigned i=0;i<4;i++)if(o->directory.descriptors[i]!=-1)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_FILES;i++)if(o->files[i].writer!=-1||o->files[i].reader!=-1||
  o->files[i].writer_close_attempted||o->files[i].reader_close_attempted||o->files[i].writer_closed||o->files[i].reader_closed)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_DIRECTORIES;i++)if(o->directories[i].fd!=-1||o->directories[i].close_attempted||o->directories[i].closed)return -1;
 for(unsigned i=0;i<ARX_GUARDIAN_V2_COMMISSION_SCANS;i++)if(o->scans[i].directory||o->scans[i].fd!=-1||o->scans[i].close_attempted)return -1;
 return 0;
}
int arx_guardian_v2_commission(struct arx_guardian_v2_commission_owner *o,
 const unsigned char instance[32],const unsigned char r[368],const unsigned char v[104],const unsigned char *b,size_t n)
{
 unsigned char expected[32];memset(expected,0x66,32);
 CHECK(!arx_guardian_v2_commission_available(o)&&!memcmp(instance,expected,32)&&!memcmp(r,record,368)&&
  !memcmp(v,verifier,104)&&n==baseline_size&&!memcmp(b,baseline,n)&&fake.input_offset==fake.input_size);
 v2_calls++;o->phase=v2_refuse?ARX_GUARDIAN_V2_COMMISSION_UNSAFE:ARX_GUARDIAN_V2_COMMISSION_STORAGE_PREPARED;
 return v2_refuse?-1:0;
}
static struct arx_guardian_initial_owner prepare(void)
{
 struct arx_guardian_initial_owner o=setup();
 fake.input_size=literal("internal/policycompiler/testdata/initial-commission-v3.bin",fake.input,sizeof(fake.input));
 CHECK(fake.input_size==200+baseline_size);v2_calls=0;v2_refuse=0;return o;
}
int main(void)
{
 /* Also execute the unchanged actual legacy expectations with these same input
  * fakes. No V2 body or availability call may be needed on the legacy API. */
 CHECK(!legacy_fixture_main());
 struct arx_guardian_initial_owner o=prepare();
 struct arx_guardian_v2_commission_owner v2=ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;
 if(arx_guardian_commission_admission()) {
  CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&!fake.calls&&!v2_calls);
  CHECK(o.phase==ARX_GUARDIAN_INITIAL_NEW&&v2.phase==ARX_GUARDIAN_V2_COMMISSION_NEW);return 0;
 }
 CHECK(!arx_guardian_commission_entry_v2(&o,&v2)&&v2_calls==1&&v2.phase==ARX_GUARDIAN_V2_COMMISSION_STORAGE_PREPARED&&o.phase==ARX_GUARDIAN_INITIAL_NEW);
 int before=fake.calls;CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&fake.calls==before&&v2_calls==1);
 o=entry_setup();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;v2_calls=0;
 CHECK(!arx_guardian_commission_entry_v2(&o,&v2)&&!v2_calls&&o.phase==ARX_GUARDIAN_INITIAL_STORAGE_PREPARED&&v2.phase==ARX_GUARDIAN_V2_COMMISSION_NEW);
 o=enrolled_setup();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;v2_calls=0;
 CHECK(!arx_guardian_commission_entry_v2(&o,&v2)&&!v2_calls&&o.phase==ARX_GUARDIAN_INITIAL_STORAGE_PREPARED&&v2.phase==ARX_GUARDIAN_V2_COMMISSION_NEW);
 o=prepare();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;fake.input_limit=97;
 CHECK(!arx_guardian_commission_entry_v2(&o,&v2)&&v2_calls==1);
 for(unsigned cut=0;cut<200;cut++) {
  o=prepare();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;fake.input_size=cut;
  CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&!v2_calls&&!fake.opened[0]);
  before=fake.calls;CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&fake.calls==before);
 }
 for(unsigned mutation=0;mutation<11;mutation++) {
  o=prepare();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;
  if(mutation<6)memset(fake.input+8+32*mutation,0,32);
  if(mutation==6)fake.input[200]='X';
  if(mutation==7)fake.input[208]=255;
  if(mutation==8)fake.input_size--;
  if(mutation==9)fake.input[fake.input_size++]=0;
  if(mutation==10)fake.input[0]='X';
  CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&!v2_calls&&!fake.opened[0]);
 }
 o=prepare();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;v2.files[0].writer=8;
 CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&!fake.calls&&!v2_calls);
 o=prepare();v2=(struct arx_guardian_v2_commission_owner)ARX_GUARDIAN_V2_COMMISSION_INITIALIZER;v2_refuse=1;
 CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&v2_calls==1&&v2.phase==ARX_GUARDIAN_V2_COMMISSION_UNSAFE);
 before=fake.calls;CHECK(arx_guardian_commission_entry_v2(&o,&v2)==-1&&fake.calls==before&&v2_calls==1);
 o=prepare();CHECK(arx_guardian_commission_entry(&o)==-1&&!v2_calls&&!fake.opened[0]);
 puts("actual03 dispatcher and unchanged01/02 fixture passed; V2 writer intercepted");return 0;
}
