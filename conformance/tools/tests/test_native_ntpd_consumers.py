# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('ntpd_consumers', ROOT / 'tools/native-ntpd-consumers.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def admission():
    return dict(fixture_preflight=True, serial_peer_refusals=24, malformed_refusals=9, idle_descriptors=5,
                rights=[dict(sent_rights=n, disposition='fail-stop', reconciled=True) for n in (1, 125)],
                cohort=dict(wrong_peers=8, pinned_reads=16, refresh_requests=8, scheduled=1, coalesced=5, throttled=2, bounded=True))


def public():
    return json.dumps(dict(version=1, kind=M.KIND, profile='openbsd-7.9-amd64', passed=M.CHECKS,
                           native_result='unsatisfied', cached_reads=64, admission=admission()))


def receipt():
    flags = ('independent_components_passed', 'source_inputs_unchanged', 'bootstrap_key_rejected',
             'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged', 'startup_tests_passed',
             'release_manifest_native_signature_verified', 'release_installed_imsg_and_manual_match',
             'ntpd_native_profile_verified', 'ntpd_static_image_dependency_audit',
             'independent_native_bracket_agreement', 'native_inputs_unchanged')
    v = dict.fromkeys(flags, True)
    v.update(kind=M.KIND, working_tree_dirty=False, service_snapshot_kind='passive-accounting-name-set', native_result='unsatisfied')
    v['snapshots'] = {name: dict(unchanged=True, before_sha256='0'*64, after_sha256='0'*64) for name in
                      ('config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'ntpd-files')}
    v['snapshots']['routes']['topology_unchanged'] = True
    v['probes'] = {name: dict(exit=0, passed=True) for name in M.STARTUP_PROBES | {'independent-component-tests'}}
    v['probes']['ntpd-unprivileged-controller-refusal'] = dict(exit=1, refused=True)
    v['probes']['independent-ntpd-consumers'] = dict(exit=0, stdout=public(), stderr='')
    return v


class NTPDCompositionTests(unittest.TestCase):
    def test_synchronized_profile_needs_both_brackets_and_real_consumer_result(self):
        v = receipt()
        v.update(loopback_ready_before_baseline=True, loopback_ready_after_checks=True,
                 qualified_native_inputs=dict.fromkeys(M.LOOP_FILES, 'a'*64))
        self.assertFalse(M.synchronized_report(v))
        v['native_result'] = 'satisfied'
        self.assertFalse(M.synchronized_report(v))
        v['probes']['independent-ntpd-consumers']['stdout'] = public().replace('unsatisfied', 'satisfied')
        self.assertTrue(M.synchronized_report(v))
        for key in ('loopback_ready_before_baseline', 'loopback_ready_after_checks',
                    'native_inputs_unchanged', 'vm_teardown', 'independent_native_bracket_agreement'):
            self.assertFalse(M.synchronized_report(v | {key: False}))
        for path in M.LOOP_FILES:
            self.assertFalse(M.synchronized_report(v | {'qualified_native_inputs':
                v['qualified_native_inputs'] | {path: 'missing'}}))

    def test_incomplete_or_synthetic_receipts_cannot_qualify(self):
        self.assertTrue(M.qualified(receipt()))
        for name in M.CHECKS:
            v = json.loads(public()); v['passed'].remove(name)
            self.assertFalse(M.valid_probe(0, json.dumps(v)))
        for value in (True, '0', None, 1): self.assertFalse(M.valid_probe(value, public()))
        for field, bad in (('cached_reads', True), ('cached_reads', 63), ('native_result', 'unknown'),
                           ('profile', 'portable'), ('version', True), ('passed', M.CHECKS[::-1])):
            v = json.loads(public()); v[field] = bad
            self.assertFalse(M.valid_probe(0, json.dumps(v)))
        self.assertFalse(M.valid_probe(0, public().replace('"version": 1', '"version": 1, "version": 1')))
        for name in M.PROBES:
            v = receipt(); del v['probes'][name]
            self.assertFalse(M.qualified(v), name)
        for name, value in receipt().items():
            if value is True:
                v = receipt(); v[name] = False
                self.assertFalse(M.qualified(v), name)
        v = receipt(); v['native_result'] = 'satisfied'
        self.assertFalse(M.qualified(v))
        v = receipt(); v['working_tree_dirty'] = True
        self.assertFalse(M.qualified(v))

    def test_every_preservation_snapshot_required_and_route_counters_are_separate(self):
        for name in receipt()['snapshots']:
            v = receipt(); del v['snapshots'][name]
            self.assertFalse(M.qualified(v), name)
            v = receipt(); v['snapshots'][name]['after_sha256'] = 'not-a-hash'
            self.assertFalse(M.qualified(v), name)
            v = receipt(); v['snapshots'][name]['topology_unchanged' if name == 'routes' else 'unchanged'] = False
            self.assertFalse(M.qualified(v), name)
        v = receipt(); v['snapshots']['ntpd-files']['after_sha256'] = '1'*64
        self.assertFalse(M.qualified(v))
        v = receipt(); v['snapshots']['routes'].update(unchanged=False, after_sha256='1'*64)
        self.assertTrue(M.qualified(v))

    def test_preparation_has_no_retry_and_restores_transport_after_failure(self):
        experiment = M.CompositionExperiment({}, {}, None, {})
        with patch.object(M, 'VM') as vm:
            original = vm.remote
            def prepared(config, report): vm.remote(config, 'true')
            with patch.object(experiment, '_prepare', side_effect=prepared) as run:
                experiment.prepare(Path('/unused'), {})
                self.assertEqual(run.call_count, 1)
                self.assertEqual(vm.command.call_count, 1)
                self.assertIn('-oConnectTimeout=15', vm.command.call_args.args[0])
                self.assertIs(vm.remote, original)
            with patch.object(experiment, '_prepare', side_effect=ValueError('stop')):
                with self.assertRaises(ValueError): experiment.prepare(Path('/unused'), {})
                self.assertIs(vm.remote, original)

    def test_grouped_stages_match_executable_and_native_core_is_not_cross_built(self):
        source = (ROOT / 'internal/readcheck/ntpd_run.go').read_text() + (ROOT / 'internal/readcheck/ntpd_admission.go').read_text()
        for check in M.CHECKS: self.assertIn('"' + check + '"', source)
        driver = (ROOT / 'tools/native-ntpd-consumers.py').read_text()
        self.assertIn('NATIVE.STARTUP.StartupExperiment.prepare(self, config, report)', driver)
        self.assertNotIn("(CORE, 'core',", driver)
        self.assertIn('NATIVE.PROTO.agrees(before, text, after)', driver)

    def test_native_baseline_uses_latest_capture_and_refuses_other_image_changes(self):
        v = dict(ntpd_native_sha256={'/bsd': 'old', '/usr/sbin/ntpctl': 'same'},
                 ntpd_protocol_native_sha256={'/usr/bin/signify': 'pinned'},
                 composition_native_sha256={'/usr/libexec/arxwall-ntpd-status': 'reader'},
                 startup_native_sha256={'/bsd': 'after-build'}, consumer_binary_sha256={'console': 'consumer'})
        fixed, changes = M.native_inputs(v)
        self.assertEqual(fixed['/bsd'], 'after-build')
        self.assertEqual(changes['/bsd'], dict(earlier_sha256='old', baseline_sha256='after-build'))
        self.assertEqual(fixed['/usr/sbin/ntpctl'], 'same')
        self.assertEqual(fixed['/home/arxwall-ntpd-consumers/console'], 'consumer')
        v['startup_native_sha256']['/usr/sbin/ntpctl'] = 'changed'
        with self.assertRaises(ValueError): M.native_inputs(v)

    def test_admission_receipt_requires_every_send_denial_and_joined_cohort(self):
        self.assertTrue(M.valid_admission(admission()))
        for field in admission():
            v=admission(); del v[field]
            self.assertFalse(M.valid_admission(v),field)
        for field in ('serial_peer_refusals','malformed_refusals','idle_descriptors'):
            v=admission();v[field]=True;self.assertFalse(M.valid_admission(v),field)
        for key,bad in (('wrong_peers',7),('pinned_reads',15),('refresh_requests',9),('scheduled',True),('bounded',False),('throttled',0)):
            v=admission();v['cohort'][key]=bad;self.assertFalse(M.valid_admission(v),key)
        for index in range(2):
            for key,bad in (('sent_rights',128),('disposition','sent-error'),('reconciled',False)):
                v=admission();v['rights'][index][key]=bad;self.assertFalse(M.valid_admission(v),key)
