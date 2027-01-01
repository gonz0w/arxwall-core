#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent rule composition using only Core's disposable fixture preparation."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent, ROOT.parent / 'console'
REPORT = ROOT / '.tools/native-rules-report.json'
FAILURE = ROOT / '.tools/native-rules-failure.json'
READ, RULES = None, None  # No sibling repository imports during CI.
CHECKS = ['rules-missing-api-cli-console', 'rules-capability-authentication-and-selectors',
          'rules-native-oracle-api-cli-console-and-pages',
          'rules-wrong-uid-primary-group-no-fact-denials',
          'rules-wrong-uid-supplementary-group-no-fact-denials',
          'rules-correct-uid-wrong-primary-gid-no-fact-denials',
          'rules-mixed-prepared-callers-no-fact-denials',
          'rules-peer-denial-pinned-views-and-native-resumption',
           'rules-admission-empty-eof-interlock-and-recovery',
          'rules-admission-wrong-version-interlock-and-recovery',
          'rules-admission-duplicate-key-interlock-and-recovery',
          'rules-admission-trailing-byte-interlock-and-recovery',
          'rules-admission-oversized-request-interlock-and-recovery',
          'rules-admission-one-right-interlock-and-recovery',
          'rules-admission-125-rights-interlock-and-recovery',
          'rules-admission-missing-write-eof-interlock-and-recovery',
          'rules-admission-failure-archives-and-original-images-preserved',
          'rules-pinned-cache-remains-immutable',
          'rules-listener-outage-retains-stale-facts', 'rules-explicit-fixture-restart-recovers',
          'rules-worker-closed-output-stall-stale-interlock-and-recovery',
          'rules-worker-output-holding-descendant-stale-interlock-and-recovery',
          'rules-worker-output-overflow-stale-interlock-and-recovery',
          'rules-worker-complete-frame-failed-exit-stale-interlock-and-recovery',
          'rules-worker-malformed-successful-frame-stale-interlock-and-recovery',
          'rules-worker-failure-archives-and-original-image-preserved',
          'rules-active-dispatch-native-lineage-and-readonly-pf-witness',
          'rules-active-coalesced-throttled-refresh-and-pinned-read-cohort',
          'rules-active-dispatch-listener-kill-survivor-cleanup-and-stale-interlock',
          'rules-active-dispatch-explicit-archive-and-native-public-recovery',
          'rules-failed-dispatch-preserves-interlock', 'rules-core-restart-expires-api-cli-and-html',
          'rules-owned-process-and-listener-shutdown']
FLAGS = ('independent_checks_passed', 'independent_components_passed',
         'independent_rule_checks_passed', 'observation_snapshot_unchanged',
         'vm_teardown', 'baseline_unchanged', 'bootstrap_key_rejected',
         'listener_static_amd64_elf', 'fixture_prepared_before_baseline',
         'listener_worker_prepared_before_baseline',
         'source_inputs_unchanged', 'counter_oracle_refusals',
         'independent_worker_failure_checks_passed', 'worker_controller_refusals',
         'worker_original_image_restored', 'public_worker_archives_preserved', 'rule_peer_fixture_preflight', 'rule_peer_fixture_refusals', 'rule_peer_pipe_preflight', 'rule_admission_fixture_preflight', 'rule_admission_fixture_refusals', 'admission_archives_preserved', 'rule_admission_rights_preflight', 'active_dispatch_archive_preserved')
WORKER_CHECKS = ['worker-fixed-inputs-and-reserved-identity-preflight',
                 'worker-initial-native-counter-bracket',
                 'worker-closed-output-stall-timeout-and-recovery',
                 'worker-retained-output-descendant-timeout-and-recovery',
                 'worker-output-overflow-denial-and-recovery',
                 'worker-complete-frame-failed-exit-denial-and-recovery',
                 'worker-malformed-successful-frame-denial-and-recovery',
                 'worker-closed-output-descendant-cleanup-and-recovery',
                 'worker-process-cap-descendant-cleanup-and-recovery',
                 'worker-original-image-restored-and-reserved-identity-empty']
KIND = 'independent-native-active-request-cohort-dispatch-admission-peer-worker-rule-composition-not-full-m1-acceptance'
RULE_KIND = 'independent-active-request-cohort-dispatch-admission-peer-worker-rule-composition-not-full-m1-acceptance'


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate worker receipt field')
        value[key] = item
    return value


def valid_worker_probe(exit_code, output, *, pressure80=False):
    if exit_code != 0 or len(output) > 8192:
        return False
    try:
        value = json.loads(output, object_pairs_hook=unique_object)
        return (isinstance(value, dict) and type(value.get('version')) is int and
                value['version'] == 1 and
                value.get('kind') == 'independent-worker-failure-matrix-not-full-m1-acceptance' and
                value.get('profile') == ('openbsd-8.0-amd64' if pressure80 else 'openbsd-7.9-amd64') and
                value.get('passed') == WORKER_CHECKS)
    except (ValueError, TypeError):
        return False


def valid_probe(exit_code, output, *, pressure80=False):
    if exit_code != 0 or len(output) > 8192:
        return False
    try:
        value = json.loads(output, object_pairs_hook=unique_object)
        return (isinstance(value, dict) and type(value.get('version')) is int and value['version'] == 1 and
                value.get('kind') == RULE_KIND and
                value.get('profile') == ('openbsd-8.0-amd64' if pressure80 else 'openbsd-7.9-amd64') and value.get('passed') == CHECKS and
                valid_peer_evidence(value.get('rule_peer_denials')) and
                valid_admission_evidence(value.get('rule_admission_failures')) and
                valid_pressure_evidence(value.get('rule_active_request_cohort')))
    except (ValueError, TypeError):
        return False


def valid_pressure_evidence(value):
    keys = {'refresh_requests','coalesced','throttled','pinned_reads','page_count','bounded'}
    return (isinstance(value, dict) and set(value) == keys and
            all(type(value[k]) is int for k in keys - {'bounded'}) and
            value['refresh_requests'] == 24 and value['pinned_reads'] == 8 and
            value['page_count'] == 3 and value['bounded'] is True and
            value['coalesced'] > 0 and value['throttled'] > 0 and
            value['coalesced'] + value['throttled'] == 24)


def valid_peer_evidence(value):
    expected = [{'phase':phase,'mode':mode,'denials':32} for phase in ('serial','mixed') for mode in (1,2,3)]
    return (isinstance(value,list) and len(value)==6 and all(isinstance(row,dict) and
            set(row)=={'phase','mode','denials'} and type(row['mode']) is int and
            type(row['denials']) is int for row in value) and value==expected)


def valid_admission_evidence(value):
    requests=['', '{"version":2,"operation":"pf-rules"}', '{"version":1,"version":1,"operation":"pf-rules"}', '{"version":1,"operation":"pf-rules"}x', 'x'*129]+['{"version":1,"operation":"pf-rules"}']*3
    if not isinstance(value,list) or len(value)!=8:
        return False
    for mode,row in enumerate(value,1):
        if not isinstance(row,dict) or set(row)!={'mode','sent_bytes','sent_rights','closure'}:
            return False
        if any(type(row[k]) is not int for k in ('mode','sent_bytes','sent_rights')) or row['mode']!=mode or row['sent_bytes']!=len(requests[mode-1]) or row['sent_rights']!=({6:1,7:125}.get(mode,0)) or row['closure'] not in (('eof','reset') if mode==7 else ('eof',)):
            return False
    return True


def qualified(report, *, pressure80=False):
    try:
        probe = report['probes']['independent-worker-failure-matrix']
        public = report['probes']['independent-rule-composition']
        if pressure80 and (report.get('counter_oracle_preflight') is not True or
                           report.get('aggregate_unchanged') is not True or
                           not READ.qualified(report, pressure80=True)):
            return False
        return (all(report.get(key) is True for key in FLAGS) and report.get('kind') == KIND and
                type(probe['exit']) is int and valid_worker_probe(probe['exit'], probe['stdout'].encode(), pressure80=pressure80) and
                probe['passed'] is True and probe['stderr'] == '' and
                type(public['exit']) is int and valid_probe(public['exit'], public['stdout'].encode(), pressure80=pressure80) and
                public['passed'] is True and public['stderr'] == '' and
                valid_archive_hashes(report['public_worker_archive_sha256'],
                    report['supervision_native_sha256']['/home/arxwall-supervision/worker.original']) and
                valid_admission_archives(report['admission_archive_sha256']) and
                report['active_dispatch_archive_sha256']=={'/home/arxwall-listener-state/dispatch-fault-1.state':hashlib.sha256(b'!').hexdigest()})
    except (KeyError, TypeError, AttributeError):
        return False


def valid_archive_hashes(value, normal):
    if not isinstance(value, dict) or not isinstance(normal, str) or not re.fullmatch(r'[0-9a-f]{64}', normal):
        return False
    expected = {'/home/arxwall-listener-state/worker-fault-' + str(n) + '.state':
                hashlib.sha256(b'!').hexdigest() for n in range(1, 6)}
    expected['/home/arxwall-startup/jail/worker'] = normal
    return value == expected


def valid_admission_archives(value):
    return isinstance(value,dict) and value == {
        '/home/arxwall-listener-state/admission-fault-'+str(n)+'.state':hashlib.sha256(b'!').hexdigest() for n in range(1,9)}


def candidate_inputs():
    selected = READ.candidate_inputs()
    selected['conformance'] |= READ.inputs(ROOT, ('cmd/arxwall-worker-check',), ('tools/native-rules/peer-denial.c', 'tools/native-rules/admission-failure.c'))
    selected['core'] |= RULES.RuleObservationsExperiment(None).source_hashes()
    # VM.run adds its own bootstrap/profile/probe inputs to the source receipt.
    # Select them before building too, rather than accepting a partial closure.
    vm_files = tuple(str(path.relative_to(CORE)) for path in
                     sorted((CORE / 'tools/native-spike').rglob('*')) if path.is_file())
    selected['core'] |= READ.inputs(CORE, (), vm_files +
        ('tools/native-spike.py', 'tools/native-vm.json', '.go-version',
         'tools/go.sh', 'tools/go-artifacts.json'))
    return selected


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare_rule_peer(vm, config, report, *, pressure80=False):
    source = ROOT / 'tools/native-rules/peer-denial.c'
    vm.required(config, 'cat > /home/arxwall-conformance/peer-denial.c', source.read_bytes())
    if vm.required(config, 'sha256 -q /home/arxwall-conformance/peer-denial.c').decode().strip() != READ.digest(source):
        raise ValueError('peer fixture source integrity failure')
    vm.required(config, 'cc ' + ('-DARX_PRESSURE_80 ' if pressure80 else '') + '-Wall -Wextra -Werror -O2 -static -o /home/arxwall-conformance/rule-peer-denial /home/arxwall-conformance/peer-denial.c')
    vm.required(config, 'chmod 555 /home/arxwall-conformance/rule-peer-denial')
    rc,out,err=vm.remote(config,'/home/arxwall-conformance/rule-peer-denial preflight',timeout=30)
    report['rule_peer_fixture_preflight']=rc==0 and not out and not err
    rc,out,err=vm.remote(config,'/home/arxwall-conformance/rule-peer-denial pipe-preflight',timeout=30)
    report['rule_peer_pipe_preflight']=rc==0 and not out and not err
    refusals=[]
    program='/home/arxwall-conformance/rule-peer-denial'
    for invocation in ("su -m nobody -c '"+program+" preflight'", program, program+' unknown', program+' preflight extra', program+' 1 unexpected', program+' 1 mixed extra'):
        rc,out,err=vm.remote(config,invocation,timeout=30)
        refusals.append(rc==1 and not out and not err)
    report['rule_peer_fixture_refusals']=all(refusals)
    if not report['rule_peer_fixture_preflight'] or not report['rule_peer_fixture_refusals'] or not report['rule_peer_pipe_preflight']:
        raise ValueError('peer fixture preflight/refusal failure')
    paths=[program,'/usr/include/sys/socket.h','/usr/include/sys/un.h','/usr/include/unistd.h','/usr/include/poll.h','/usr/include/sys/stat.h','/usr/include/sys/utsname.h','/usr/include/sys/resource.h']
    hashes=vm.required(config,'sha256 -q '+' '.join(paths)).decode().splitlines()
    if len(hashes)!=len(paths) or any(not re.fullmatch('[0-9a-f]{64}',h) for h in hashes):
        raise ValueError('peer native fingerprint failure')
    report['rule_peer_native_inputs']=[{'path':p,'sha256':h} for p,h in zip(paths,hashes,strict=True)]


def prepare_rule_admission(vm, config, report, *, pressure80=False):
    source=ROOT/'tools/native-rules/admission-failure.c'
    target='/home/arxwall-conformance/rule-admission-failure'
    vm.required(config,'cat > /home/arxwall-conformance/admission-failure.c',source.read_bytes())
    if vm.required(config,'sha256 -q /home/arxwall-conformance/admission-failure.c').decode().strip()!=READ.digest(source):
        raise ValueError('admission source integrity failure')
    vm.required(config,'cc ' + ('-DARX_PRESSURE_80 ' if pressure80 else '') + '-Wall -Wextra -Werror -O2 -static -o '+target+' /home/arxwall-conformance/admission-failure.c')
    vm.required(config,'chmod 555 '+target)
    rc,out,err=vm.remote(config,target+' preflight',timeout=30)
    report['rule_admission_fixture_preflight']=rc==0 and not out and not err
    rc,out,err=vm.remote(config,target+' rights-preflight',timeout=30)
    report['rule_admission_rights_preflight']=rc==0 and not out and not err
    refusals=[]
    for invocation in ("su -m nobody -c '"+target+" preflight'",target,target+' unknown',target+' 0',target+' 9',target+' 1 extra'):
        rc,out,err=vm.remote(config,invocation,timeout=30)
        refusals.append(rc==1 and not out and not err)
    report['rule_admission_fixture_refusals']=all(refusals)
    if not report['rule_admission_fixture_preflight'] or not report['rule_admission_fixture_refusals'] or not report['rule_admission_rights_preflight']:
        raise ValueError('admission preflight/refusal failure')
    paths=[target,'/usr/include/sys/socket.h','/usr/include/sys/un.h','/usr/include/unistd.h','/usr/include/poll.h','/usr/include/sys/resource.h','/usr/include/sys/utsname.h','/usr/include/signal.h','/usr/include/fcntl.h','/usr/include/grp.h','/usr/include/stddef.h','/usr/include/stdio.h','/usr/include/stdlib.h','/usr/include/string.h','/usr/include/time.h']
    hashes=vm.required(config,'sha256 -q '+' '.join(paths)).decode().splitlines()
    if len(hashes)!=len(paths) or any(not re.fullmatch('[0-9a-f]{64}',h) for h in hashes):
        raise ValueError('admission native fingerprints invalid')
    report['rule_admission_native_inputs']=[{'path':p,'sha256':h} for p,h in zip(paths,hashes,strict=True)]


def experiment_type(*, pressure80=False, build_dir=None):
    class RuleExperiment(RULES.RuleObservationsExperiment):
        def __init__(self, archive, selected, revisions):
            super().__init__(archive)
            self.selected, self.revisions = selected, revisions

        def source_hashes(self):
            if candidate_inputs() != self.selected:
                raise ValueError('candidate source changed after selection')
            return self.selected['core']

        def prepare_rule_fixture(self, config, report):
            # Stateful labelled rules would affect the aggregate state-count oracle.
            if not pressure80:
                super().prepare_rule_fixture(config, report)

        def prepare(self, config, report):
            vm = RULES.VM
            vm.required(config, 'install -d -m 755 /home/arxwall-conformance')
            prepare_rule_peer(vm, config, report, pressure80=pressure80)
            prepare_rule_admission(vm, config, report, pressure80=pressure80)
            super().prepare(config, report)
            # Parent preparation leaves the earlier standalone test worker in
            # the startup jail. Its native test suites normally replace it.
            # Compose the actual reviewed worker explicitly before our baseline,
            # without running or borrowing those product test assertions.
            vm = RULES.VM
            source = '/home/arxwall-supervision/worker.original'
            target = '/home/arxwall-startup/jail/worker'
            vm.required(config, '/usr/bin/install -m 555 ' + source + ' ' + target)
            expected = report['supervision_native_sha256'][source]
            if vm.required(config, 'sha256 -q ' + target).decode().strip() != expected:
                raise ValueError('actual listener worker image integrity failure')
            report['listener_worker_sha256'] = {target: expected}
            report['listener_worker_prepared_before_baseline'] = True
            if candidate_inputs() != self.selected:
                raise ValueError('candidate source changed during preparation')
            report['kind'] = KIND
            report['candidate_revisions'], report['candidate_inputs'] = self.revisions, self.selected
            report['conformance_binary_sha256'] = {}
            vm.required(config, 'install -d -m 755 /home/arxwall-conformance')
            binaries = (
                (ROOT, 'arxwall-check-openbsd-amd64', 'arxwall-check'),
                (ROOT, 'arxwall-rule-check-openbsd-amd64', 'arxwall-rule-check'),
                (ROOT, 'arxwall-worker-check-openbsd-amd64', 'arxwall-worker-check'),
                (ROOT, 'readcheck-openbsd.test', 'readcheck.test'),
                (CONSOLE, 'arxwall-console-openbsd-amd64', 'arxwall-console'))
            if pressure80:
                binaries += ((ROOT, 'arxwall-pf-check-openbsd-amd64', 'arxwall-pf-check'),)
            for root, filename, name in binaries:
                path = (build_dir if build_dir is not None else root / '.tools/build') / filename
                if path.is_symlink() or not path.is_file():
                    raise ValueError('invalid candidate executable')
                destination = '/home/arxwall-conformance/' + name
                vm.required(config, 'cat > ' + destination, path.read_bytes(), timeout=180)
                expected = READ.digest(path)
                if vm.required(config, 'sha256 -q ' + destination).decode().strip() != expected:
                    raise ValueError('guest executable integrity failure')
                vm.required(config, 'chmod 555 ' + destination)
                report['conformance_binary_sha256'][name] = expected
            vm.required(config, 'install -d -m 755 /home/arxwall-conformance/src/internal/readcheck /home/arxwall-conformance/src/testdata')
            vector = ROOT / 'testdata/management-v1-examples.json'
            destination = '/home/arxwall-conformance/src/testdata/management-v1-examples.json'
            vm.required(config, 'cat > ' + destination, vector.read_bytes())
            vm.required(config, 'chmod 644 ' + destination)
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(vector):
                raise ValueError('guest component vector integrity failure')

            report['conformance_binary_sha256']['rule-peer-denial']=report['rule_peer_native_inputs'][0]['sha256']
            report['conformance_binary_sha256']['rule-admission-failure']=report['rule_admission_native_inputs'][0]['sha256']
            READ.prepare_counter_oracle(vm, config, report)
            if pressure80:
                rc, out, err = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/counter-oracle'", timeout=30)
                if rc or err or not out.startswith(b'ARXWALL-COUNTERS-1\n') or not out.endswith(b'\n'):
                    raise ValueError('counter oracle preflight failed')
                report['counter_oracle_preflight'] = True
                READ.prepare_pf_kernel_oracle(vm, config, report)
                READ.prepare_resource_meter(vm, config, report)

                before = vm.snapshot(config)
                self.probe_read(config, report)
                after = vm.snapshot(config)
                report['aggregate_snapshots'] = {
                    k: [hashlib.sha256(snapshot[k]).hexdigest() for snapshot in (before, after)]
                    for k in vm.SNAPSHOTS}
                report['aggregate_unchanged'] = all(
                    vm.route_topology(before[k]) == vm.route_topology(after[k])
                    if k == 'routes' else before[k] == after[k] for k in vm.SNAPSHOTS)
                if not report['aggregate_unchanged']:
                    raise ValueError('aggregate snapshot changed before rule preparation')
                super().prepare_rule_fixture(config, report)

        def probe_read(self, config, report):
            vm = RULES.VM
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c 'cd /home/arxwall-conformance/src/internal/readcheck; exec /home/arxwall-conformance/readcheck.test -test.v -test.timeout=90s'", timeout=120)
            required = set()
            for path in (ROOT / 'internal/readcheck').glob('*_test.go'):
                required.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.M))
            actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', out.decode(), re.M))
            passed = rc == 0 and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')
            report['probes']['independent-components'] = {'exit': rc, 'passed': passed, 'required_tests': sorted(required), 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_components_passed'] = passed
            print('Independent components: ' + str(passed), flush=True)
            products = self.products
            READ.counter_oracle_refusals(vm, config, report)
            ordinary = '/home/arxwall-conformance/arxwall-check --disposable --native' + products
            rc, out, err = vm.remote(config, 'ulimit -c 0; ' + ordinary, timeout=60)
            refused = rc == 1 and not out and err.strip() == b'explicit unprivileged disposable candidates required'
            report['probes']['conformance-root-refusal'] = {'exit': rc, 'refused': refused}
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + ordinary + "'", timeout=600)
            passed = not err and READ.valid_probe(rc, out, pressure80=pressure80)
            report['probes']['independent-read-composition'] = {'exit': rc, 'passed': passed, 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_checks_passed'] = refused and passed
            print('Independent native read composition: ' + str(passed), flush=True)
            if pressure80:
                if not (report['independent_components_passed'] and report['independent_checks_passed']
                        and report['counter_oracle_refusals'] and not report['probes']['independent-components']['stderr']):
                    raise ValueError('component or ordinary read prerequisites failed')
                summary = json.loads(out)
                report['route_counts'] = summary['route_counts']
                report['counter_rows'] = summary['counter_rows']
                invocation = ('/home/arxwall-conformance/arxwall-pf-check --disposable' + products
                              + ' --launcher /home/arxwall-helper/launcher')
                READ.probe_pf(vm, config, report, invocation, pressure80=True)
                if not report['independent_pf_checks_passed']:
                    raise ValueError('aggregate pressure refused, stop before worker fixtures')

        products = (' --core /home/arxwall-rule-observations/arxwall-core'
                    ' --control /home/arxwall-rule-observations/arxwallctl'
                    ' --console /home/arxwall-conformance/arxwall-console')

        def probe(self, config, report):
            if not pressure80:
                self.probe_read(config, report)
            vm = RULES.VM
            products = self.products
            checker = '/home/arxwall-conformance/arxwall-worker-check'
            refusals = []
            for invocation, code, diagnostic in (
                    ("su -m nobody -c '" + checker + " --disposable'", 1,
                     b'explicit root disposable worker fixture required'),
                    (checker, 1, b'explicit root disposable worker fixture required'),
                    (checker + ' --unexpected', 2, b'invalid worker conformance arguments'),
                    (checker + ' --disposable extra', 2, b'invalid worker conformance arguments')):
                rc, out, err = vm.remote(config, 'ulimit -c 0; ' + invocation, timeout=30)
                refusals.append({'exit': rc, 'refused': rc == code and not out and err.strip() == diagnostic})
            report['probes']['worker-controller-refusals'] = refusals
            report['worker_controller_refusals'] = all(row['refused'] for row in refusals)
            rc, out, err = vm.remote(config, 'ulimit -c 0; ' + checker + ' --disposable', timeout=200)
            passed = valid_worker_probe(rc, out, pressure80=pressure80) and not err
            report['probes']['independent-worker-failure-matrix'] = {
                'exit': rc, 'passed': passed, 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_worker_failure_checks_passed'] = passed
            image = vm.required(config, 'sha256 -q /home/arxwall-startup/jail/worker').decode().strip()
            report['worker_original_image_restored'] = image == report['supervision_native_sha256']['/home/arxwall-supervision/worker.original']
            print('Independent worker failure/cleanup/recovery matrix: ' + str(passed), flush=True)
            if not (report['worker_controller_refusals'] and passed and report['worker_original_image_restored']):
                raise ValueError('worker matrix failed; do not continue with unresolved fixture')
            invocation = '/home/arxwall-conformance/arxwall-rule-check --disposable' + products
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=60)
            refused = rc == 1 and not out and err.strip() == b'explicit root disposable rule candidates required'
            report['probes']['rule-controller-unprivileged-refusal'] = {'exit': rc, 'refused': refused}
            rc, out, err = vm.remote(config, 'ulimit -c 0; ' + invocation, timeout=600)
            passed = valid_probe(rc, out, pressure80=pressure80)
            report['probes']['independent-rule-composition'] = {'exit': rc, 'passed': passed, 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_rule_checks_passed'] = refused and passed
            print('Independent native rule composition: ' + str(passed), flush=True)
            report['public_worker_archives_preserved'] = False
            report['admission_archives_preserved'] = False
            report['active_dispatch_archive_preserved'] = False
            if passed:
                paths = ['/home/arxwall-listener-state/worker-fault-' + str(n) + '.state' for n in range(1, 6)]
                paths += ['/home/arxwall-startup/jail/worker']
                hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
                expected = [hashlib.sha256(b'!').hexdigest()] * 5 + [
                    report['supervision_native_sha256']['/home/arxwall-supervision/worker.original']]
                report['public_worker_archive_sha256'] = dict(zip(paths, hashes, strict=True))
                report['public_worker_archives_preserved'] = hashes == expected
                paths=['/home/arxwall-listener-state/admission-fault-'+str(n)+'.state' for n in range(1,9)]
                hashes=vm.required(config,'sha256 -q '+' '.join(paths)).decode().splitlines()
                report['admission_archive_sha256']=dict(zip(paths,hashes,strict=True))
                report['admission_archives_preserved']=valid_admission_archives(report['admission_archive_sha256'])
                path='/home/arxwall-listener-state/dispatch-fault-1.state'
                digest=vm.required(config,'sha256 -q '+path).decode().strip()
                report['active_dispatch_archive_sha256']={path:digest}
                report['active_dispatch_archive_preserved']=digest==hashlib.sha256(b'!').hexdigest()
    return RuleExperiment


if __name__ == '__main__':
    os.umask(0o077)
    try:
        READ = load('independent_read', ROOT / 'tools/native-read.py')
        RULES = load('rule_fixture', CORE / 'tools/native-rule-observations.py')
        READ.STARTUP = RULES.STARTUP
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all three candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = candidate_inputs()
        environment = RULES.VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name in ((ROOT, 'arxwall-check'), (ROOT, 'arxwall-rule-check'),
                           (ROOT, 'arxwall-worker-check'), (CONSOLE, 'arxwall-console')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                            '.tools/build/' + name + '-openbsd-amd64', './cmd/' + name],
                           cwd=root, env=environment, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
                        '.tools/build/readcheck-openbsd.test', './internal/readcheck'],
                       cwd=ROOT, env=environment, check=True, timeout=180)
        experiment = experiment_type()(RULES.STARTUP.BINDING.fetch_go(), selected, revisions)
        RULES.VM.run(None, experiment, REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        result['source_inputs_unchanged'] = (candidate_inputs() == selected and
            result.get('source_sha256') == selected['core'] and
            result.get('candidate_inputs') == selected and result.get('candidate_revisions') == revisions)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not qualified(result):
            raise SystemExit('Independent native rule qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Independent native rule qualification failed; no raw credentials printed.')
