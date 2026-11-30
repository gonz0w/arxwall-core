/* SPDX-License-Identifier: BSD-3-Clause */
/* Exercise the real dispatcher with fixed intercepted boundary functions. */
#include "../activation-dispatch.h"
#include "../install.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>

static int admitted, granted, timed_out, confirmed, unknown;
static int opens, prepares, arms, confirms, recovers, releases;
static struct arx_guardian_install_owner owner;
static struct arx_guardian_watchdog *watchdog;
static int review_token, grant_token, prepared_token, prearm_token, activation_token, lan_token;
#define REVIEW ((struct arx_guardian_preapply *)&review_token)
#define GRANT ((struct arx_guardian_apply_grant *)&grant_token)
#define PREPARED ((const struct arx_guardian_prepared_job *)&prepared_token)
#define PREARM ((const struct arx_guardian_activation_prearm *)&prearm_token)
#define ACTIVE ((struct arx_guardian_activation *)&activation_token)
#define LAN ((struct arx_guardian_lan_owner *)&lan_token)

int arx_guardian_installed_admission(void) { return 0; }
int arx_guardian_boot_admission(void) { return 0; }
int arx_guardian_watchdog_profile(int *period, int *maximum)
{ *period=10; *maximum=20; return admitted ? 0 : -1; }
struct arx_guardian_preapply *arx_guardian_preapply_open(struct arx_guardian_install_owner *o)
{ assert(o==&owner); ++opens; return REVIEW; }
int arx_guardian_preapply_step(struct arx_guardian_preapply *p)
{ assert(p==REVIEW); return granted; }
int arx_guardian_preapply_stop(struct arx_guardian_preapply *p)
{ assert(p==REVIEW); return 0; }
int arx_guardian_preapply_retired(struct arx_guardian_preapply *p)
{ assert(p==REVIEW); return 0; }
struct arx_guardian_apply_grant *arx_guardian_preapply_grant(struct arx_guardian_preapply *p)
{ assert(p==REVIEW && granted); return GRANT; }
int arx_guardian_install_entropy(unsigned char out[32])
{ memset(out, 0xA6, 32); return 0; }
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_authorized(
    struct arx_guardian_install_owner *o, struct arx_guardian_apply_grant *g)
{ assert(o==&owner && g==GRANT); ++prepares; return PREPARED; }
const struct arx_guardian_activation_prearm *arx_guardian_activation_prepare(
    const struct arx_guardian_prepared_job *p, struct arx_guardian_watchdog *w)
{ assert(p==PREPARED && w->phase==ARX_GUARDIAN_NEW); watchdog=w; return PREARM; }
int arx_guardian_watchdog_arm(struct arx_guardian_watchdog *w, int period, int maximum)
{ assert(w==watchdog && prepares==1 && period==10 && maximum==20); ++arms; w->period=period; w->phase=ARX_GUARDIAN_ARMED; return 0; }
struct arx_guardian_activation *arx_guardian_activation_begin(const struct arx_guardian_activation_prearm *p)
{ assert(p==PREARM && arms==1); owner.activation=ACTIVE; return ACTIVE; }
struct arx_guardian_lan_owner *arx_guardian_lan_open(struct arx_guardian_activation *a)
{ assert(a==ACTIVE); return LAN; }
int arx_guardian_lan_stop(struct arx_guardian_lan_owner *l)
{ assert(l==LAN); return 0; }
int arx_guardian_lan_retired(struct arx_guardian_lan_owner *l)
{ assert(l==LAN); return 0; }
int arx_guardian_lan_step(struct arx_guardian_lan_owner *l)
{
    assert(l==LAN);
    if (confirmed) { ++confirms; watchdog->phase=ARX_GUARDIAN_RELEASED; }
    return confirmed;
}
int arx_guardian_watchdog_expire(struct arx_guardian_watchdog *w)
{
    assert(w==watchdog && w->phase==ARX_GUARDIAN_ARMED);
    if (unknown) return -1;
    if (timed_out) w->phase=ARX_GUARDIAN_RECOVERING;
    return timed_out;
}
int arx_guardian_watchdog_recover(struct arx_guardian_watchdog *w)
{ assert(w==watchdog); w->phase=ARX_GUARDIAN_RECOVERING; return 0; }
int arx_guardian_watchdog_heartbeat(struct arx_guardian_watchdog *w)
{ assert(w==watchdog); return 0; }
void arx_guardian_watchdog_uncertain(struct arx_guardian_watchdog *w)
{ assert(w==watchdog); w->phase=ARX_GUARDIAN_UNSAFE; }
int arx_guardian_activation_recover(const struct arx_guardian_prepared_job *p, const unsigned char *id)
{
    assert(p==PREPARED && id[0]==0xA6 && watchdog->phase==ARX_GUARDIAN_RECOVERING);
    ++recovers; watchdog->phase=ARX_GUARDIAN_RELEASED; return 0;
}
int arx_guardian_activation_release(struct arx_guardian_activation *a)
{ assert(a==ACTIVE && watchdog->phase==ARX_GUARDIAN_RELEASED); ++releases; owner.activation=NULL; return 0; }

int main(int argc, char **argv)
{
    assert(argc==2);
    struct arx_guardian_dispatch d={0};
    assert(arx_guardian_dispatch_review(&d,&owner)==-1 && !opens);
    admitted=1;
    assert(!arx_guardian_dispatch_review(&d,&owner) && opens==1);
    assert(arx_guardian_dispatch_review(&d,&owner)==-1);
    assert(arx_guardian_dispatch_step(&d)==1 && !prepares && !arms);
    if (!strcmp(argv[1],"cancel")) {
        assert(!arx_guardian_dispatch_stop(&d) && !arms);
        return 0;
    }
    granted=1;
    assert(arx_guardian_dispatch_step(&d)==1 && prepares==1 && arms==1);
    unknown=!strcmp(argv[1],"unknown");
    timed_out=!strcmp(argv[1],"timeout");
    confirmed=!strcmp(argv[1],"confirm");
    assert(unknown||timed_out||confirmed);
    if (unknown) {
        assert(arx_guardian_dispatch_step(&d)==-1 && !recovers && !releases);
        assert(arx_guardian_dispatch_stop(&d)==-1 && !recovers);
        return 0;
    }
    assert(arx_guardian_dispatch_step(&d)==1);
    assert(recovers==timed_out && confirms==confirmed);
    assert(!arx_guardian_dispatch_step(&d) && releases==1);
    assert(d.watchdog==NULL && watchdog->phase==ARX_GUARDIAN_RELEASED);
    assert(!arx_guardian_dispatch_step(&d) && recovers==timed_out);
    puts("dispatcher settlement passed with intercepted boundaries");
    return 0;
}
