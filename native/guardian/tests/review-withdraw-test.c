/* SPDX-License-Identifier: BSD-3-Clause */
/* Exercise the actual intent framing, review selection and drain paths.
 * Install ownership and LAN dispatch are intercepted at their boundaries. */
#include "../run.c"
#include <assert.h>
#include <stdio.h>

static struct arx_guardian_install_owner owner;
static struct arx_guardian_preapply_binding binding;
static int opens, stops, stale, retired, retained;
static struct arx_guardian_apply_plan { int unused; } plan_token;
#define PLAN (&plan_token)

int arx_guardian_apply_plan_binding(const struct arx_guardian_apply_plan *p,
    struct arx_guardian_preapply_binding *out)
{
    assert(p == PLAN);
    *out = binding;
    return stale;
}

int arx_guardian_dispatch_review(struct arx_guardian_dispatch *d,
    struct arx_guardian_install_owner *o)
{
    assert(o == &owner && d == &actual_run.activation);
    opens++;
    return 0;
}

int arx_guardian_install_plan_stop(struct arx_guardian_install_owner *o,
    const struct arx_guardian_apply_plan *p)
{
    assert(o == &owner && p == PLAN);
    stops++;
    return 0;
}

int arx_guardian_install_plan_retire(const struct arx_guardian_apply_plan *p)
{
    assert(p == PLAN);
    if (retired == 1 && !retained) owner.plan = NULL;
    return retired;
}

static struct arx_guardian_run *ready(void)
{
    struct arx_guardian_run *r = &actual_run;
    memset(r, 0, sizeof(*r));
    r->owner = &owner;
    r->plan = owner.plan = PLAN;
    r->state = READY;
    r->observed_plan = 1;
    memcpy(r->buffer, "ARXGI02\n", 8);
    r->buffer[8] = 13;
    put32(r->buffer + 16, 32);
    memset(r->key, 'a', 64);
    memcpy(r->buffer + 24, r->key, 64);
    binding.epoch[0] = 1;
    binding.confirmed_revision[0] = 2;
    binding.plan_id[0] = 3;
    binding.sequence = 7;
    memcpy(r->buffer + 88, binding.epoch, 32);
    put64(r->buffer + 120, binding.sequence);
    memcpy(r->buffer + 128, binding.confirmed_revision, 32);
    memcpy(r->buffer + HEADER2, binding.plan_id, 32);
    retired = 1;
    stops = opens = stale = retained = 0;
    return r;
}

int main(void)
{
    struct arx_guardian_run *r = ready();
    assert(!header_valid(r) && !header2_valid(r));
    r->buffer[19] = 31;
    assert(header_valid(r));
    const unsigned fields[] = {24, 88, 127, 128, HEADER2};
    for (size_t i = 0; i < sizeof(fields)/sizeof(fields[0]); i++) {
        r = ready();
        r->buffer[fields[i]] ^= 1;
        assert(review_intent(r) && !stops && !opens);
    }
    r = ready(); stale = 1;
    assert(review_intent(r) && !stops);
    r = ready(); r->artifact_plan = PLAN;
    assert(review_intent(r) && !stops);
    r = ready(); r->activation.phase = ARX_DISPATCH_ACTIVE;
    assert(review_intent(r) && !stops);
    r = ready(); r->buffer[8] = 11;
    assert(!review_intent(r) && opens == 1);
    r->buffer[8] = 13;
    assert(review_intent(r) && !stops);
    r = ready(); retired = 0;
    assert(review_intent(r) && r->state != IDLE && r->plan == PLAN);
    r = ready(); retained = 1;
    assert(review_intent(r) && r->state != IDLE);
    r = ready();
    assert(!review_intent(r) && !opens && stops == 1);
    assert(!r->plan && !owner.plan && r->state == IDLE && !r->observed_plan);
    assert(review_intent(r) && stops == 1);
    /* A retired LAN review with no grant cannot occupy the slot forever.
     * Do not return to idle if the original owner still has a plan. */
    r = ready(); r->observed_plan = 0;
    assert(!finish_dispatch(r) && !r->plan && !owner.plan && stops == 1 && r->state == IDLE);
    r = ready(); r->observed_plan = 0; retained = 1;
    assert(finish_dispatch(r) && r->state != IDLE);
    r = ready(); r->observed_plan = 0; retired = 0;
    assert(finish_dispatch(r) && r->plan == PLAN && r->state != IDLE);
    r = ready(); r->observed_plan = 0; owner.plan = NULL;
    assert(!finish_dispatch(r) && !r->plan && !stops && r->state == IDLE);
    puts("REVIEW_WITHDRAW_PASS");
    return 0;
}
