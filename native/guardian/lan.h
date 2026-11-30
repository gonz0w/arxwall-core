/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef ARX_GUARDIAN_LAN_H
#define ARX_GUARDIAN_LAN_H
struct arx_guardian_activation;
struct arx_guardian_lan_owner;
/* One private owner per guardian lifetime, tied to an actual active candidate.
 * No caller PID, FD, verifier, path, nonce, success boolean or receipt inputs. */
struct arx_guardian_lan_owner *arx_guardian_lan_open(struct arx_guardian_activation *);
/* Nonblocking:0pending,1known durable confirmation,-1refused/uncertain. Continue
 * polling stop/retirement after refusal; never wait here before recovery. */
int arx_guardian_lan_step(struct arx_guardian_lan_owner *);
/* Revoke admission and close the listener immediately. Child retirement remains
 * owned; this never waits for TLS/network cleanup or changes a watchdog. */
int arx_guardian_lan_stop(struct arx_guardian_lan_owner *);
/* Revoke the old issue first;0means original retirement pending,1new issue,
 * -1refused/uncertain. Same ACTIVE activation/deadline and total budgets only.
 * No nonce/expiry/receipt input, no reset/recovery or foreign-owner operation. */
int arx_guardian_lan_reissue(struct arx_guardian_lan_owner *);
int arx_guardian_lan_retired(struct arx_guardian_lan_owner *);
/* Private install/owner composition, not a public protocol. */
int arx_guardian_lan_confirm_consume(struct arx_guardian_lan_owner *,struct arx_guardian_activation *);
int arx_guardian_lan_activation_retired(struct arx_guardian_activation *);
#endif
