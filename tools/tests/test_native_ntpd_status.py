# SPDX-License-Identifier: BSD-3-Clause
"""Receipt regressions: no partial native/component outcome can be promoted."""
import copy
import importlib.util
from pathlib import Path
import unittest
import struct
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('ntpd_status', ROOT / 'tools/native-ntpd-status.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def receipt():
    return dict(kind=M.KIND, working_tree_dirty=False, source_revision='a'*40,
                bootstrap_key_rejected=True, observation_snapshot_unchanged=True, vm_teardown=True,
                baseline_unchanged=True, startup_tests_passed=True, ntpd_static_image_dependency_audit=True, ntpd_initialization_selftest_passed=True,
                release_manifest_native_signature_verified=True, release_installed_imsg_and_manual_match=True,
                ntpd_component_passed=True, ntpd_native_predicate_agreement=True, ntpd_component_inputs_unchanged=True,
                release_source_pins=copy.deepcopy(M.PROTO.SOURCE.PIN), ntpd_component_selftest=dict(M.SELFTEST),
                ntpd_component_checks=sorted(M.COMPOSITION), ntpd_native_result='unsatisfied',
                ntpd_cached_read_count=64, ntpd_idle_descriptor_count=5, ntpd_product_refusals=3, ntpd_preparation_ssh_connect_seconds=15,
                source_sha256={str(p.relative_to(ROOT)): 'b'*64 for p in M.source_files()},
                ntpd_component_native_sha256={p: 'c'*64 for p in M.NATIVE_KEYS},
                probes={p: {'passed': True, 'exit': 0} for p in M.STARTUP_PROBES},
                ntpd_protocol_native_sha256={p: (M.PROTO.SOURCE.PIN['files']['usr.sbin/ntpd/'+p.rsplit('/', 1)[1]] if p.endswith(('ntpd.h', 'ntp.h', 'log.h')) else
                     M.PROTO.SOURCE.PIN['files']['lib/libutil/imsg.h'] if p.endswith('/imsg.h') else
                     M.PROTO.SOURCE.PIN['public_key_sha256'] if p.endswith('openbsd-79-base.pub') else 'c'*64) for p in M.PROTO.NATIVE_KEYS},
                startup_native_sha256={p: 'c'*64 for p in ['/home/arxwall-startup/'+p for p in ('arxwall-core', 'arxwallctl', 'probe', 'commands.test', 'management.test')]+['/bsd', '/usr/include/sys/wait.h']},
                native_go_version='go version '+M.STARTUP.BINDING.GO['version']+' openbsd/amd64',
                go_archive_sha256=M.STARTUP.BINDING.GO['artifacts']['openbsd_amd64']['sha256'],
                ntpd_native_suite_names=sorted(M.suite('internal/ntpdstatus') | M.suite('internal/observation') | M.suite('tools/native-ntpd-status/probe')),
                snapshots={p: dict(before_sha256='d'*64, after_sha256='d'*64, unchanged=True,
                                    **({'topology_unchanged': True} if p == 'routes' else {})) for p in
                           ('config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'ntpd-files')})


class NativeNtpdStatusTests(unittest.TestCase):
    def test_complete_receipt_and_explicit_unsatisfied_are_admitted(self):
        self.assertTrue(M.qualified(receipt()))
        value = receipt()
        value['ntpd_native_result'] = 'satisfied'
        self.assertTrue(M.qualified(value))

    def test_every_boolean_source_signature_and_cleanup_is_required(self):
        for key, value in receipt().items():
            if value is True:
                bad = receipt()
                bad[key] = 1
                self.assertFalse(M.qualified(bad), key)
        for revision in ('a'*39, 'a'*41, 'G'*40, True):
            bad = receipt()
            bad['source_revision'] = revision
            self.assertFalse(M.qualified(bad))
        bad = receipt()
        bad['working_tree_dirty'] = True
        self.assertFalse(M.qualified(bad))

    def test_every_native_case_and_actual_right_send_are_required(self):
        for key in M.SELFTEST:
            bad = receipt()
            bad['ntpd_component_selftest'].pop(key)
            self.assertFalse(M.qualified(bad), key)
        for case in M.COMPOSITION:
            bad = receipt()
            bad['ntpd_component_checks'].remove(case)
            self.assertFalse(M.qualified(bad), case)
        for key in ('ntpd_cached_read_count', 'ntpd_idle_descriptor_count', 'ntpd_product_refusals'):
            for value in (0, True, str(receipt()[key])):
                bad = receipt()
                bad[key] = value
                self.assertFalse(M.qualified(bad))

    def test_source_closure_native_images_and_release_pins_are_required(self):
        for name in {str(p.relative_to(ROOT)) for p in M.source_files()}:
            bad = receipt()
            bad['source_sha256'].pop(name)
            self.assertFalse(M.qualified(bad), name)
        for key in ('source_sha256', 'ntpd_component_native_sha256'):
            bad = receipt()
            bad[key][next(iter(bad[key]))] = 'x'*64
            self.assertFalse(M.qualified(bad))
        bad = receipt()
        bad['release_source_pins']['archive_sha256'] = '0'*64
        self.assertFalse(M.qualified(bad))
        bad = receipt()
        bad['ntpd_native_suite_names'].pop()
        self.assertFalse(M.qualified(bad))

    def test_preservation_failure_cannot_be_waived_or_relabelled(self):
        for name in receipt()['snapshots']:
            bad = receipt()
            bad['snapshots'][name]['topology_unchanged' if name == 'routes' else 'unchanged'] = False
            self.assertFalse(M.qualified(bad), name)
        bad = receipt()
        bad['snapshots']['ntpd-files']['after_sha256'] = 'e'*64
        self.assertFalse(M.qualified(bad))
        bad = receipt()
        bad['snapshots'].pop('services')
        self.assertFalse(M.qualified(bad))

    def test_actual_source_closure_includes_product_client_and_vectors(self):
        actual = {str(p.relative_to(ROOT)) for p in M.source_files()}
        self.assertTrue(set(M.SOURCE_KEYS) <= actual)
        self.assertIn('internal/ntpdstatus/native_openbsd.go', actual)
        self.assertIn('internal/management/service_checks.go', actual)
        self.assertIn('docs/contracts/service-checks-v1-examples.json', actual)

    def test_native_identity_release_headers_and_prior_suites_cannot_be_dropped(self):
        for name in M.NATIVE_KEYS:
            bad = receipt()
            bad['ntpd_component_native_sha256'].pop(name)
            self.assertFalse(M.qualified(bad), name)
        for key in ('ntpd_protocol_native_sha256', 'startup_native_sha256', 'native_go_version', 'go_archive_sha256', 'probes'):
            bad = receipt()
            bad.pop(key)
            self.assertFalse(M.qualified(bad), key)
        for name in M.STARTUP_PROBES:
            bad = receipt()
            bad['probes'][name]['passed'] = False
            self.assertFalse(M.qualified(bad), name)

    def test_static_reader_requires_pie_without_external_loader(self):
        image = bytearray(120)
        image[:7] = b'\x7fELF\x02\x01\x01'
        struct.pack_into('<HHI', image, 16, 3, 62, 1)
        struct.pack_into('<Q', image, 32, 64)
        struct.pack_into('<HH', image, 54, 56, 1)
        struct.pack_into('<IIQQQQQQ', image, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
        self.assertTrue(M.static_reader_image(bytes(image)))
        struct.pack_into('<H', image, 16, 2)
        self.assertFalse(M.static_reader_image(bytes(image)))
        struct.pack_into('<H', image, 16, 3)
        struct.pack_into('<I', image, 64, 3)
        self.assertFalse(M.static_reader_image(bytes(image)))

    def test_preparation_transport_is_scoped_and_never_retries(self):
        original = M.VM.remote
        experiment = M.Experiment(Path('/unused'), {})
        with tempfile.TemporaryDirectory() as directory, patch.object(M, 'PREPARATION', Path(directory)/'private.json'), \
                patch.object(M.VM, 'command', return_value=(0, b'', b'')) as command:
            def prepared(config, report):
                M.VM.required(config, 'true')
            with patch.object(experiment, '_prepare', side_effect=prepared) as run:
                report = {}
                experiment.prepare(Path('/unused/config'), report)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(command.call_count, 1)
                self.assertIn('-oConnectTimeout=15', command.call_args.args[0])
                self.assertEqual(report['ntpd_preparation_ssh_connect_seconds'], 15)
                self.assertIs(M.VM.remote, original)
            command.reset_mock()
            with patch.object(experiment, '_prepare', side_effect=ValueError('fixed preparation failure')) as run:
                with self.assertRaises(ValueError):
                    experiment.prepare(Path('/unused/config'), {})
                self.assertEqual(run.call_count, 1)
                self.assertEqual(command.call_count, 1)
                self.assertIn('-oConnectTimeout=30', command.call_args.args[0])
                self.assertEqual(command.call_args.args[0][-1], '/usr/bin/tail -40 /var/log/authlog')
                self.assertIs(M.VM.remote, original)
            with patch.object(experiment, '_prepare', side_effect=ValueError('original preparation failure')), \
                    patch.object(M.VM, 'command', side_effect=ValueError('diagnostic unavailable')):
                with self.assertRaisesRegex(ValueError, '^original preparation failure$'):
                    experiment.prepare(Path('/unused/config'), {})
                self.assertIs(M.VM.remote, original)
