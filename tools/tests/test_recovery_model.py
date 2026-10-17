# SPDX-License-Identifier: BSD-3-Clause
"""Recovery design obligations and deliberately unsafe protocol controls."""
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    'recovery_model', Path(__file__).resolve().parents[1] / 'recovery-model.py')
MODEL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODEL
SPEC.loader.exec_module(MODEL)


def run(events, profile='atomic-specification'):
    state = MODEL.State()
    for event in events:
        choices = dict(MODEL.successors(state, profile))
        if event not in choices:
            raise AssertionError(f'event {event!r} unavailable in {state!r}')
        state = choices[event]
    return state


ACTIVATE = ('prepare-bundles', 'durably-arm', 'load-candidate',
            'clear-states-and-observe')
CONFIRM = ACTIVATE + ('verify-fresh-path', 'explicit-confirm')


class RecoveryModelTests(unittest.TestCase):
    def test_entire_atomic_specification_graph_has_no_invariant_failure(self):
        states, edges, failures = MODEL.explore('atomic-specification')
        self.assertEqual({}, failures)
        self.assertGreater(edges, len(states))
        self.assertTrue({'confirmed', 'recovered'}.issubset({s.phase for s in states}))
        self.assertEqual({'idle', 'blocked'},
                         {s.phase for s in states if not MODEL.successors(s, 'atomic-specification')})

    def test_every_unsafe_design_has_a_replayable_counterexample(self):
        for profile, expected in MODEL.PROFILES.items():
            if expected is None:
                continue
            with self.subTest(profile=profile):
                _, _, failures = MODEL.explore(profile)
                self.assertIn(expected, failures)
                final = run(failures[expected], profile)
                self.assertIn(expected, MODEL.violations(final))

    def test_lost_acknowledgement_restart_uses_durable_candidate(self):
        state = run(CONFIRM + ('atomic-durable-commit',
                              'guardian-restart-read-record', 'boot-load-record-and-clear'))
        self.assertFalse(state.acknowledged)
        self.assertEqual(('confirmed', 'candidate', 'candidate'),
                         (state.phase, state.active, state.durable))
        self.assertFalse(MODEL.violations(state))

    def test_restart_at_each_unconfirmed_boundary_restores_old_without_new_lease(self):
        for boundary in range(1, len(CONFIRM) + 1):
            with self.subTest(boundary=boundary):
                state = run(CONFIRM[:boundary] + ('guardian-restart-read-record',
                                                 'boot-load-record-and-clear'))
                self.assertEqual(('old', 'old'), (state.active, state.durable))
                self.assertEqual('idle' if boundary == 1 else 'recovered', state.phase)
                choices = dict(MODEL.successors(state, 'atomic-specification'))
                self.assertNotIn('load-candidate', choices)
                self.assertNotIn('explicit-confirm', choices)

    def test_commit_and_deadline_have_both_orderings(self):
        won = run(CONFIRM + ('atomic-durable-commit', 'deadline-after-commit', 'ack-confirmed'))
        lost = run(CONFIRM + ('deadline-before-commit', 'restore-confirmed-and-clear', 'report-recovered'))
        self.assertEqual(('confirmed', 'candidate'), (won.phase, won.durable))
        self.assertEqual(('recovered', 'old'), (lost.phase, lost.durable))
        self.assertNotIn('atomic-durable-commit',
                         dict(MODEL.successors(lost, 'atomic-specification')))

    def test_async_write_finishes_after_reported_recovery_and_changes_boot_target(self):
        state = run(CONFIRM + ('deadline-before-commit', 'restore-confirmed-and-clear',
                              'report-recovered', 'complete-submitted-write'),
                    'late-storage-publication')
        self.assertEqual(('recovered', 'old', 'candidate'),
                         (state.phase, state.active, state.durable))
        self.assertIn('recovered_boot_divergence', MODEL.violations(state))

    def test_restart_negative_control_reopens_an_already_expired_window(self):
        expired = run(CONFIRM + ('deadline-before-commit',))
        self.assertTrue(expired.expired)
        restarted = run(CONFIRM + ('deadline-before-commit', 'unsafe-restart-new-window'),
                        'restart-window')
        self.assertFalse(restarted.expired)
        self.assertEqual('awaiting', restarted.phase)
        self.assertIn('restart_resumed_unconfirmed', MODEL.violations(restarted))

    def test_unknown_storage_cannot_confirm_recover_or_restart_into_success(self):
        for boundary in range(len(CONFIRM) + 1):
            state = run(CONFIRM[:boundary] + ('storage-ordering-unknown',))
            self.assertEqual('blocked', state.phase)
            self.assertEqual([], MODEL.successors(state, 'atomic-specification'))
            self.assertFalse(state.acknowledged)

    def test_fresh_path_does_not_auto_confirm(self):
        state = run(ACTIVATE + ('verify-fresh-path',))
        self.assertEqual(('awaiting', 'old'), (state.phase, state.durable))
        self.assertFalse(state.confirm_requested)
        self.assertNotIn('atomic-durable-commit',
                         dict(MODEL.successors(state, 'atomic-specification')))
        self.assertNotIn('explicit-confirm',
                         dict(MODEL.successors(run(ACTIVATE), 'atomic-specification')))

    def test_incomplete_exploration_is_failure_not_passing_report(self):
        with self.assertRaisesRegex(RuntimeError, 'exploration incomplete'):
            MODEL.explore('atomic-specification', max_states=2)
        with self.assertRaisesRegex(ValueError, 'unknown model profile'):
            MODEL.explore('invented-profile')

    def test_machine_report_preserves_synthetic_scope_and_all_controls(self):
        report = MODEL.report()
        self.assertTrue(report['passed'])
        self.assertFalse(report['native_qualification'])
        self.assertTrue(report['atomic_commit_expiry_is_assumed_not_implemented'])
        self.assertEqual(set(MODEL.PROFILES), {p['profile'] for p in report['profiles']})
        self.assertTrue(all(p['complete_finite_graph'] for p in report['profiles']))

    def test_report_fails_when_invariant_or_positive_coverage_checks_are_removed(self):
        with patch.object(MODEL, 'violations', return_value=set()):
            self.assertFalse(MODEL.report()['passed'])
        original = MODEL.successors

        def missing_commit(state, profile):
            return [(event, following) for event, following in original(state, profile)
                    if profile != 'atomic-specification' or event != 'atomic-durable-commit']

        with patch.object(MODEL, 'successors', side_effect=missing_commit):
            report = MODEL.report()
        self.assertFalse(report['passed'])
        specification = report['profiles'][0]
        self.assertEqual([], specification['observed_violations'])
        self.assertIsNone(specification['required_outcome_witnesses']['explicit_confirmation'])
