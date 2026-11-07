# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import json
from pathlib import Path
import re
import unittest
from unittest.mock import patch
import test_native_forwarding_core as CORE
import test_native_ntpd_consumers as NTP
import test_native_forwarding as PEER

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('native_forwarding_ntpd', ROOT / 'tools/native-forwarding-ntpd.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def receipt(stage):
    value = dict(version=1, stage=stage, checks=list(M.CHECKS[stage]))
    if stage == 'stopped': value['composition'] = json.loads(NTP.public())
    return value


def report():
    v = CORE.CoreForwardingTests().report()
    v.update(schema=9, kind=M.KIND, product_failure_scope=list(M.SCOPE), ntpd_controller_stopped=True,
             ntpd_control=[receipt(stage) for stage in M.CHECKS], ntpd_event_order=list(M.EVENTS),
             revisions=dict(core='a'*40, console='b'*40, conformance='c'*40),
             ntpd_forwarding_authority_refusal=dict(exit=1, refused=True))
    native = NTP.receipt()
    native.update(candidate_revisions=v['revisions'], ntpd_native_sha256={'/bsd':'a'*64},
                  ntpd_protocol_native_sha256={}, composition_native_sha256={}, startup_native_sha256={},
                  consumer_binary_sha256={'console':'b'*64}, native_preparation_overlap_changes={})
    native['qualified_native_inputs'] = M.CONSUMERS.native_inputs(native)[0]
    required = sorted({name for p in (ROOT / 'internal/readcheck').glob('*_test.go') for name in re.findall(r'^func ((?:Test|Fuzz)\w+)\(', p.read_text(), re.M)})
    native['probes']['independent-component-tests'].update(required_tests=required, stdout=''.join('--- PASS: '+n+' (0.00s)\n' for n in required)+'PASS\n', stderr='')
    v['ntpd_native_composition'] = native
    for family in (4,6):
        v['traffic'][f'ntpd-outage-burst{family}'] = v['traffic'].pop(f'core-outage-burst{family}')
        v['traffic'][f'stream{family}'] = PEER.result(f'long{family}',1800,1) | dict(elapsed_ms=198000)
    return v


class NTPDForwardingTests(unittest.TestCase):
    def test_complete_native_composition_and_traffic_required_together(self):
        self.assertTrue(M.qualified(report()))
        for field in ('ntpd_control','ntpd_event_order','ntpd_native_composition','ntpd_controller_stopped','snapshots','revisions','ntpd_forwarding_authority_refusal'):
            v=report();v.pop(field);self.assertFalse(M.qualified(v),field)
        for field in M.FORWARDING.FLAGS:
            v=report();v[field]=False;self.assertFalse(M.qualified(v),field)
        for field in report()['traffic']:
            v=report();v['traffic'].pop(field);self.assertFalse(M.qualified(v),field)
        for change in (dict(schema=True),dict(product_failure_tests_executed=1),dict(ntpd_event_order=M.EVENTS[::-1]),dict(ntpd_controller_stopped=1)):
            self.assertFalse(M.qualified(report()|change))
        for field in ('native_inputs_unchanged','independent_components_passed','independent_native_bracket_agreement'):
            v=report();v['ntpd_native_composition'][field]=False;self.assertFalse(M.qualified(v),field)
        v=report();v['ntpd_native_composition']['probes']['independent-component-tests']['stdout']='PASS';self.assertFalse(M.qualified(v))
        v=report();v['ntpd_native_composition']['qualified_native_inputs']['/bsd']='c'*64;self.assertFalse(M.qualified(v))
        for field in ('config-files','pf-rules','forwarding','routes','services','ntpd-files'):
            v=report();v['ntpd_native_composition']['snapshots'][field]['topology_unchanged' if field=='routes' else 'unchanged']=False;self.assertFalse(M.qualified(v),field)
    def test_checkpoints_refuse_skipped_assertions_and_incomplete_final_composition(self):
        for stage in M.CHECKS:
            self.assertEqual(M.control_result(json.dumps(receipt(stage)).encode(),stage),receipt(stage))
            for assertion in M.CHECKS[stage]:
                v=receipt(stage);v['checks'].remove(assertion)
                with self.assertRaises(ValueError):M.control_result(json.dumps(v).encode(),stage)
        for stage in M.CONSUMERS.CHECKS:
            v=receipt('stopped');v['composition']['passed'].remove(stage)
            with self.assertRaises(ValueError):M.control_result(json.dumps(v).encode(),'stopped')
        for value in [b'[]',b'{}',b'{"stage":"ready","stage":"ready"}',b'x'*8193]:
            with self.assertRaises(ValueError):M.control_result(value,'ready')
    def test_outage_bursts_precede_recovery_and_both_streams_must_continue(self):
        log=[]
        class Future:
            ended=False
            def done(self):return self.ended
        streams={4:Future(),6:Future()}
        profile=M.NTPDProfile()
        def send(command,stage,r):log.append(command);r['ntpd_event_order'].append(stage)
        profile.send=send
        def peer(vm,config,mode,count,connections):log.append(mode);return PEER.result(mode,count,connections)
        with patch.object(M.FORWARDING,'peer',peer):profile.window(None,{'source':None},streams,dict(ntpd_event_order=[],traffic={}))
        self.assertEqual(log,['kill','burst4','burst6','restart'])
        streams[6].ended=True;log.clear()
        with patch.object(M.FORWARDING,'peer',peer):
            with self.assertRaises(ValueError):profile.window(None,{'source':None},streams,dict(ntpd_event_order=[],traffic={}))
        self.assertEqual(log,['kill'])
        streams[6].ended=False;log.clear()
        def ended(*args):streams[4].ended=True;return peer(*args)
        with patch.object(M.FORWARDING,'peer',ended):
            with self.assertRaises(ValueError):profile.window(None,{'source':None},streams,dict(ntpd_event_order=[],traffic={}))
        self.assertEqual(log,['kill','burst4'])

    def test_shared_startup_receives_initialized_nested_probe_report(self):
        from unittest.mock import MagicMock
        vm=MagicMock();vm.environment.return_value={};vm.SNAPSHOTS={}
        vm.remote.return_value=(1,b'',b'explicit owned native disposable candidates required')
        factory=MagicMock();experiment=factory.return_value
        def prepare(config,native):
            self.assertEqual(native['probes'],{})
            native['probes']['startup-proof']={}
        def prerequisites(config,native):
            self.assertIn('startup-proof',native['probes'])
            native.update(independent_components_passed=True,startup_tests_passed=True)
        experiment.prepare.side_effect=prepare;experiment.prerequisites.side_effect=prerequisites
        with patch.object(M.CONSUMERS,'CompositionExperiment',factory), patch.object(M.subprocess,'run'), patch.object(M.subprocess,'check_output',return_value=b''), patch.object(M.CONSUMERS,'candidate_inputs',return_value={}), patch.object(M.CONSUMERS,'NATIVE'):
            profile=M.NTPDProfile();r={'revisions':dict(core='a'*40,console='b'*40,conformance='c'*40)}
            profile.prepare(vm,Path('/unused'),r)
        self.assertIs(r['core_native_build'],r['ntpd_native_composition'])
        self.assertEqual(experiment.prepare.call_count,1)
        self.assertEqual(experiment.prerequisites.call_count,1)

    def test_portable_import_does_not_read_missing_product_siblings(self):
        # A fresh child interpreter prevents a previously loaded Core module
        # from masking the isolated-repository CI boundary.
        import shutil
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory(prefix='arxwall-ci-import-') as directory:
            repo=Path(directory)/'arxwall-conformance';(repo/'tools').mkdir(parents=True)
            for path in (ROOT/'tools').glob('native-*.py'):
                shutil.copyfile(path,repo/'tools'/path.name)
            script="import importlib.util; from pathlib import Path; p=Path('tools/native-forwarding-ntpd.py'); s=importlib.util.spec_from_file_location('isolated_ntpd',p); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); assert m.CONSUMERS.NATIVE is None and m.CORE_DRIVER.STARTUP is None"
            result=subprocess.run([sys.executable,'-c',script],cwd=repo,capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr.decode())
