/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_INSTALL_H
#define ARX_GUARDIAN_INSTALL_H
#include "store-open.h"
#include "install-platform.h"
#include "store-v2.h"
enum arx_guardian_install_phase { ARX_GUARDIAN_INSTALL_NEW = 0,
	ARX_GUARDIAN_INSTALL_UNSAFE, ARX_GUARDIAN_INSTALL_MAPPED,
	ARX_GUARDIAN_INSTALL_CLOSED, ARX_GUARDIAN_INSTALL_PREPARED,
	ARX_GUARDIAN_INSTALL_ACTIVATING, ARX_GUARDIAN_INSTALL_TERMINAL };
enum arx_guardian_install_fd { ARX_INSTALL_BASELINE = 0,
	ARX_INSTALL_STAGE, ARX_INSTALL_INPUT, ARX_INSTALL_PROGRAM, ARX_INSTALL_PF,
	ARX_INSTALL_ROOT_BASELINE,
	ARX_INSTALL_CANDIDATE_WRITE, ARX_INSTALL_ARMED_WRITE,
	ARX_INSTALL_FDS };
struct arx_guardian_prepared_job;
struct arx_guardian_activation;
struct arx_guardian_activation_prearm;
struct arx_guardian_lan_owner;
struct arx_guardian_lan_profile;
struct arx_guardian_watchdog;
struct arx_guardian_verifier_job;
struct arx_guardian_v2_pending;
struct arx_guardian_apply_plan;
struct arx_guardian_apply_grant;
struct arx_guardian_install_owner {
	/* Same original enrolled boot/target chain. Init exactly as boot-owner NEW;
	 * every fd to -1, everything else zero. Initialization is not admission. */
	struct arx_guardian_boot_owner boot;
	struct arx_guardian_store_owner directory;
	struct arx_guardian_pending authority;
	int fd[ARX_INSTALL_FDS];
	unsigned int close_attempted;
	/* Only birth inside the fixed operation assigns child. Never deserialize or
	 * adopt a PID. A reaped original stays recorded but is never signalled again. */
	pid_t child;
	int birth_uncertain, reaped, status, ticket_open, ticket_end_attempted;
	uint32_t ticket, count;
	struct arx_guardian_store_metadata staged, staged_directory;
	struct arx_guardian_recovery_intent selected;
	unsigned char administrator[ARX_GUARDIAN_ADMINISTRATOR_BYTES];
	unsigned char authority_bytes[ARX_GUARDIAN_RECORD_BYTES];
	unsigned char armed_bytes[ARX_GUARDIAN_RECORD_BYTES];
	enum arx_guardian_store_slot stage_slot;
	/* One attempted append on this actual live owner, never reset on failure. */
	int prepare_attempted;
	struct arx_guardian_prepared_job *prepared;
	struct arx_guardian_activation *activation;
	/* SAME original map object selected by known CF/RF settlement. Never copy
	 * its PF ticket/FD/PID into a successor. Completed attempts remain linked
	 * for original ownership/once-close history; this is not disk retention. */
	struct arx_guardian_install_owner *selected_map;
	struct arx_guardian_activation *completed;
	/* Assigned only by the explicit actual V2 protected-store/material path.
	 * These borrowed owners never come from serialized records or client FDs. */
	struct arx_guardian_v2_store *v2;
	/* Actual boot operation is reserved by the fixed constructor only. Neither
	 * these fields nor a selected manifest can register a replacement root. */
	struct arx_guardian_v2_boot *v2_boot;
	unsigned boot_entropy_calls, boot_entropy_limit;
	int boot_map_ready, boot_complete, network_enabled, network_required;
	const struct arx_guardian_v2_material *material;
	int material_borrow_retired;
	struct arx_guardian_v2_selection v2_selection;
	struct arx_guardian_apply_plan *plan;
	unsigned char labels[ARX_GUARDIAN_INSTALL_RULES_MAX][ARX_GUARDIAN_INSTALL_LABEL_BYTES];
	enum arx_guardian_install_phase phase;
};
/* INITIAL and no capture only. Real installed admission stays false. The exact
 * loader/staging/wait/readback path is implemented below that joint boundary;
 * protected bytes, matching labels and constructors cannot establish original
 * target/compiler provenance or exclusive installed lifetime. */
int arx_guardian_install_initial(struct arx_guardian_install_owner *);
/* Actual protected boot selection: INITIAL, or the first armed job's PREVIOUS/
 * CANDIDATE. No client selection argument and no new timer/epoch/result record.
 * Repeated-job journal rollover and runtime activation remain separate gaps. */
int arx_guardian_install_boot(struct arx_guardian_install_owner *);
/* Explicit protected V2 boot loader behind BOTH unchanged boot/installed gates.
 * P loads PREVIOUS then seals RF; T/B loads selected. A known distinct B epoch
 * follows actual load/readback before plan admission. No V1 guessing/migration,
 * old timer restoration or original-producer qualification is inferred. */
int arx_guardian_install_boot_v2(struct arx_guardian_install_owner *);
/* Same actual bootstrap object and currently retained installed map only.
 * No copied owner/parsed receipt or Core peer can construct service custody. */
int arx_guardian_install_service_current(struct arx_guardian_install_owner *);
/* Corroborated selected-confirmed DATA from the SAME actual bootstrap owner.
 * Sequence zero is valid. Zero output on refusal; never a map/owner factory. */
struct arx_guardian_authority {
	unsigned char epoch[32], revision[32];
	uint64_t sequence;
};
int arx_guardian_install_authority(struct arx_guardian_install_owner *,
    struct arx_guardian_authority *);
/* Private root revocation of THIS unconsumed plan, including unsafe-map drain.
 * Never a Core CANCEL verb, grant refund, durable NoApply or child retirement.
 * Old completed preparation history is retained; only actual plan_retire may
 * release original compiler ownership and clear the same current plan. */
int arx_guardian_install_plan_stop(struct arx_guardian_install_owner *,
    const struct arx_guardian_apply_plan *);
/* Negative replay guard from this process's retained original plan registry:
 * 1 known spent/current key,0 known absent,-1 refused/unknown. A seen key never
 * allocates a replacement after drain; this is not durable/public idempotency. */
int arx_guardian_install_plan_key_seen(struct arx_guardian_install_owner *,
    const unsigned char [64]);
/* Same issued key/expected tuple only:0 known,1 absent/refused,-1 unavailable.
 * phase1 compiling,2 current READY,3 actual terminal retirement,4 unresolved.
 * Phases 5 (confirmed) and 6 (restored) identify the latest released job.
 * Only phases 2, 5 and 6 return a plan ID. Absence is never retired. */
int arx_guardian_install_attempt_state(struct arx_guardian_install_owner *,const unsigned char [64],
    const struct arx_guardian_authority *,unsigned *,unsigned char [32]);
/* Exact original observed plan expiry DATA only.0 known,1 absent/refused,
 * -1 unavailable. Expired never means retired, canceled or reusable. */
int arx_guardian_install_plan_expired(struct arx_guardian_install_owner *,const unsigned char [64],
    const struct arx_guardian_authority *,const unsigned char [32],int *);
/* Private guardian request DATA only: exact bounded ARXCQ01 frame and an exact
 *64 lowercase-hex idempotency key. No context/IDs/PF/caller authority supplied. */
const struct arx_guardian_apply_plan *arx_guardian_install_plan_begin(
    struct arx_guardian_install_owner *, const unsigned char *, size_t,
    const unsigned char [64]);
/*0 started,1 stale before reservation,-1 other refusal/unknown. out is NULL
 * before reservation and retains the SAME actual partial attempt thereafter.
 * Comparison occurs INSIDE actual plan admission before allocation/key/entropy/
 * compiler work; an external authority preflight is not a substitute. */
int arx_guardian_install_plan_begin_at(struct arx_guardian_install_owner *,
    const unsigned char *, size_t, const unsigned char [64],
    const struct arx_guardian_authority *, const struct arx_guardian_apply_plan **);
int arx_guardian_install_plan_step(const struct arx_guardian_apply_plan *);
int arx_guardian_install_plan_observed_begin_at(struct arx_guardian_install_owner *,
    const unsigned char *,size_t,const unsigned char [64],const struct arx_guardian_authority *,
    const struct arx_guardian_apply_plan **);
/* Failed original compiler drain only:0 pending,1 known retired,-1 held.
 * Consumed grants/unknown durable outcomes never become replacement work. */
int arx_guardian_install_plan_retire(const struct arx_guardian_apply_plan *);
/* Actual same-plan grant consumption precedes the first durable V2 write. */
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_authorized(
    struct arx_guardian_install_owner *, struct arx_guardian_apply_grant *);
/* Actual fixed compiler's completed immutable DATA only; no candidate bytes,
 * path, FD or compiler proof supplied by a caller. IDs remain bound DATA.
 * The opaque result is durable PREPARATION, never activation/challenge, caller,
 * watchdog or current-policy authority. No hardware period constructor exists. */
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_job(
    struct arx_guardian_install_owner *, const unsigned char *,
    const unsigned char *, const unsigned char *);
int arx_guardian_install_preparation_current(const struct arx_guardian_prepared_job *);
/* Complete both immutable native inputs and known initial-ticket retirement
 * before arming this same NEW watchdog. The opaque result is not activation. */
const struct arx_guardian_activation_prearm *arx_guardian_activation_prepare(
    const struct arx_guardian_prepared_job *, struct arx_guardian_watchdog *);
/* Only the same subsequently ARMED watchdog can start this retained context.
 * Opaque activation is issued only after actual load/reap/clear/map. */
struct arx_guardian_activation *arx_guardian_activation_begin(
    const struct arx_guardian_activation_prearm *);
int arx_guardian_activation_current(struct arx_guardian_activation *);
struct arx_guardian_activation_binding {
	unsigned char epoch[32], job[32], request[32], candidate_revision[32];
	unsigned char candidate_bundle[32], reserved_commit[32];
	char compiler_profile[64];
	uint64_t armed_sequence, original_deadline;
	/* Derived only from the actual prepared owner, never a request flag. The
	 * current legacy install consumer remains version1; V2 needs its real bridge. */
	unsigned protocol_version;
};
/* Binding/profile/verifier outputs are DATA, never transport/confirm receipts.
 * Actual PF descriptors stay internal. Every getter corroborates this owner. */
int arx_guardian_activation_binding(struct arx_guardian_activation *, struct arx_guardian_activation_binding *);
int arx_guardian_activation_administrator(struct arx_guardian_activation *, unsigned char *);
int arx_guardian_activation_lan_profile(struct arx_guardian_activation *, struct arx_guardian_lan_profile *);
int arx_guardian_activation_lan_ingress(struct arx_guardian_activation *, const struct arx_guardian_lan_profile *, int);
/* Current installed composition has no V2 prepared owner and refuses these
 * borrows. They cannot be supplied by a caller or inferred from wire bytes. */
struct arx_guardian_verifier_job *arx_guardian_activation_verifier_job(struct arx_guardian_activation *);
const struct arx_guardian_v2_pending *arx_guardian_activation_pending(struct arx_guardian_activation *);
/* Only the actual private LAN owner may consume its owned connection result. */
int arx_guardian_activation_confirm(struct arx_guardian_activation *, struct arx_guardian_lan_owner *);
/* Prepared ownership permits one safe previous attempt even if no successful
 * activation capability was issued. Never races admitted/uncertain publication. */
int arx_guardian_activation_recover(const struct arx_guardian_prepared_job *, const unsigned char *);
/* Retire unselected work after known settlement/LAN retirement, while the
 * selected actual PF transaction stays continuously owned by original install.
 * Full shutdown is the separate install_release operation. */
int arx_guardian_activation_release(struct arx_guardian_activation *);
/* Same live owner and retained native read transaction only. No transferable
 * map/receipt or durable-generation authority is issued. */
int arx_guardian_install_current(struct arx_guardian_install_owner *);
/* Known descriptor cleanup only; unknown original-child outcome keeps ownership.
 * No file removal/reset/replacement or imported-child adoption exists. */
int arx_guardian_install_release(struct arx_guardian_install_owner *);
#endif
