# SPDX-License-Identifier: BSD-3-Clause
"""Finite recovery specification experiment; no disk, clock, PF or runtime API.

The atomic specification ASSUMES indivisible durable publication versus expiry.
It supplies an obligation for a future native arbiter, not an implementation of it.
The asynchronous negative control deliberately removes that assumption.
"""
from collections import deque
from dataclasses import dataclass, replace
import json


PROFILES = {
    'atomic-specification': None,
    'activate-before-arm': 'mutation_without_durable_arm',
    'skip-state-clear': 'awaiting_without_state_clear',
    'ack-before-durable': 'acknowledgement_without_durable_commit',
    'late-storage-publication': 'recovered_boot_divergence',
    'restart-window': 'restart_resumed_unconfirmed',
    'proofless-confirmation': 'confirmation_without_fresh_proof',
}
MAX_STATES = 10000


@dataclass(frozen=True)
class State:
    phase: str = 'planned'
    prepared: bool = False
    armed: bool = False
    mutated: bool = False
    active: str = 'old'
    cleared: bool = False
    expired: bool = False
    fresh_proof: bool = False
    confirm_requested: bool = False
    durable: str = 'old'
    timely_commit: bool = False
    pending_write: bool = False
    acknowledged: bool = False
    restarted: bool = False
    boot_target: str = ''


def successors(state, profile):
    """Single events; before/at-deadline order is explored in both directions."""
    if profile not in PROFILES:
        raise ValueError('unknown model profile')
    s = state
    result = []

    def event(name, **changes):
        result.append((name, replace(s, **changes)))

    if s.phase == 'planned':
        event('prepare-bundles', phase='prepared', prepared=True)
    if s.phase == 'prepared':
        event('durably-arm', phase='armed', armed=True)
        if profile == 'activate-before-arm':
            event('unsafe-load-before-arm', phase='activating', mutated=True,
                  active='candidate', cleared=False)
    if s.phase == 'armed' and not s.expired:
        event('load-candidate', phase='activating', mutated=True,
              active='candidate', cleared=False)
    if s.phase == 'activating' and not s.expired:
        event('clear-states-and-observe', phase='awaiting', cleared=True)
        if profile == 'skip-state-clear':
            event('unsafe-await-without-clear', phase='awaiting')
    if s.phase == 'awaiting' and not s.expired:
        if not s.fresh_proof:
            event('verify-fresh-path', fresh_proof=True)
        if s.fresh_proof or profile == 'proofless-confirmation':
            event('explicit-confirm', phase='committing', confirm_requested=True,
                  pending_write=profile == 'late-storage-publication')
    if s.phase == 'committing' and s.durable == 'old' and not s.expired:
        if profile == 'ack-before-durable' and not s.acknowledged:
            event('unsafe-ack-before-durable', acknowledged=True)
        if profile != 'late-storage-publication':
            event('atomic-durable-commit', durable='candidate', timely_commit=True)
    if s.pending_write:
        # A submitted storage publication can finish after expiry/recovery. No
        # cancellation, native fence or process-kill guarantee is smuggled in.
        event('complete-submitted-write', pending_write=False, durable='candidate',
              timely_commit=not s.expired)
    if s.phase == 'committing' and s.durable == 'candidate':
        event('ack-confirmed', phase='confirmed', acknowledged=True)

    if (s.armed and not s.expired
            and s.phase in ('armed', 'activating', 'awaiting', 'committing')):
        if s.durable == 'candidate':
            # Commit won; expiry cannot switch the authoritative revision back.
            event('deadline-after-commit', expired=True)
        else:
            event('deadline-before-commit', expired=True, phase='recovering')

    if s.phase == 'recovering':
        event('restore-confirmed-and-clear', phase='restored', active=s.durable,
              mutated=True, cleared=True)
    if s.phase == 'restored':
        event('report-recovered', phase='recovered')

    if not s.restarted and s.phase not in ('booting', 'blocked', 'idle'):
        if profile == 'restart-window' and s.armed and s.durable == 'old':
            event('unsafe-restart-new-window', restarted=True, expired=False,
                  phase='awaiting', fresh_proof=False)
        else:
            # Guardian restart, not a power-loss simulation. Reading the durable
            # record and loading it are separate events, exposing late writers.
            event('guardian-restart-read-record', restarted=True, phase='booting',
                  boot_target=s.durable)
    if s.phase == 'booting':
        target_phase = ('confirmed' if s.boot_target == 'candidate'
                        else 'recovered' if s.armed else 'idle')
        event('boot-load-record-and-clear', phase=target_phase,
              active=s.boot_target, cleared=True, mutated=s.armed or s.mutated)

    # Unknown reads/ordering cannot be resolved from the currently active PF.
    # This is an absorbing refusal in the specification, not a recovery method.
    if s.phase not in ('blocked', 'idle'):
        event('storage-ordering-unknown', phase='blocked')
    return result


def violations(s):
    """State invariants separate from the transition relation."""
    found = set()
    if s.mutated and not (s.prepared and s.armed):
        found.add('mutation_without_durable_arm')
    if s.phase == 'awaiting' and not s.cleared:
        found.add('awaiting_without_state_clear')
    if s.confirm_requested and not s.fresh_proof:
        found.add('confirmation_without_fresh_proof')
    if s.acknowledged and not (s.durable == 'candidate' and s.timely_commit):
        found.add('acknowledgement_without_durable_commit')
    if s.durable == 'candidate' and not s.timely_commit:
        found.add('late_durable_commit')
    if s.phase == 'confirmed' and not (
            s.active == 'candidate' and s.durable == 'candidate' and s.cleared
            and s.confirm_requested and s.timely_commit):
        found.add('false_confirmed_outcome')
    if s.phase == 'recovered' and not (
            s.active == s.durable and s.cleared):
        found.add('recovered_boot_divergence')
    if s.phase == 'recovered' and (s.active != 'old' or s.durable != 'old'):
        found.add('false_recovered_outcome')
    if (s.restarted and s.armed and s.durable == 'old'
            and s.phase in ('armed', 'activating', 'awaiting', 'committing')):
        found.add('restart_resumed_unconfirmed')
    return found


def explore(profile, max_states=MAX_STATES):
    """Breadth-first complete finite graph, including unsafe successors.

    No depth cutoff or pruning at the first violation: late completion can be
    reached after an apparently successful recovery. State equality deduplicates
    equivalent histories; paths retained here are shortest witnesses only.
    """
    initial = State()
    traces = {initial: ()}
    queue = deque([initial])
    counterexamples = {}
    edges = 0
    while queue:
        state = queue.popleft()
        for code in sorted(violations(state)):
            counterexamples.setdefault(code, traces[state])
        for event, following in successors(state, profile):
            edges += 1
            if following not in traces:
                if len(traces) >= max_states:
                    raise RuntimeError('state bound reached; exploration incomplete')
                traces[following] = traces[state] + (event,)
                queue.append(following)
    return traces, edges, counterexamples


def report():
    profiles = []
    passed = True
    for profile, expected in PROFILES.items():
        states, edges, failures = explore(profile)
        satisfied = not failures if expected is None else expected in failures
        witnesses = {}
        if expected is None:
            # Refuse a vacuous invariant pass if required outcomes disappeared.
            conditions = {
                'explicit_confirmation': lambda s: s.phase == 'confirmed' and s.acknowledged and not s.restarted,
                'expiry_recovers_old': lambda s: s.phase == 'recovered' and s.expired and not s.restarted,
                'restart_recovers_unconfirmed': lambda s: s.phase == 'recovered' and s.restarted,
                'durable_commit_survives_lost_ack': lambda s: s.phase == 'confirmed' and s.restarted and not s.acknowledged,
                'unknown_blocks': lambda s: s.phase == 'blocked' and not successors(s, profile),
            }
            for name, condition in conditions.items():
                path = next((list(path) for state, path in states.items() if condition(state)), None)
                witnesses[name] = path
                satisfied = satisfied and path is not None
        passed = passed and satisfied
        profiles.append({
            'profile': profile, 'states': len(states), 'transitions': edges,
            'complete_finite_graph': True,
            'expected_violation': expected,
            'observed_violations': sorted(failures),
            'expected_result_observed': satisfied,
            'counterexample': list(failures.get(expected, ())),
            'required_outcome_witnesses': witnesses,
        })
    return {
        'version': 1,
        'kind': 'synthetic-bounded-recovery-specification',
        'native_qualification': False,
        'atomic_commit_expiry_is_assumed_not_implemented': True,
        'scope': 'one job, old/candidate policy, one guardian restart, deadline ordering',
        'passed': passed,
        'profiles': profiles,
    }


if __name__ == '__main__':
    result = report()
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result['passed'] else 1)
