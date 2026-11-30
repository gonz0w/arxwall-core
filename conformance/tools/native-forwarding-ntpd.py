#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Full independent ntpd composition with fixed dual-stack traffic checkpoints."""
import json
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import importlib.util

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

CORE_DRIVER = load('ntpd_forwarding_core', ROOT / 'tools/native-forwarding-core.py')
FORWARDING = CORE_DRIVER.FORWARDING
CONSUMERS = load('ntpd_forwarding_consumers', ROOT / 'tools/native-ntpd-consumers.py')
# Portable CI imports this repository without checked-out product siblings.
# Native tooling is loaded only by the explicit native entry below.
def initialize_native():
    CONSUMERS.NATIVE = load('ntpd_forwarding_native', CONSUMERS.CORE / 'tools/native-ntpd-status.py')
    CONSUMERS.VM = CONSUMERS.NATIVE.VM
    CORE_DRIVER.STARTUP = CONSUMERS.NATIVE.STARTUP

KIND = 'native-ntpd-pause-kill-explicit-recovery-dual-stack-forwarding-not-full-m1'
SCOPE = ['owned-ntpd-reader-pause-resume-kill-explicit-recovery']
CHECKS = {
    'ready': ['native-reader-api-cli-console-parity', 'admission-and-mixed-cohort-complete'],
    'killed': ['owned-reader-pause-timeout-and-resume', 'owned-reader-sigkill-reaped',
               'same-core-stale-native-error-api-cli-console', 'retained-endpoint-restart-refused'],
    'recovered': ['exact-dead-endpoint-reconciled', 'same-image-reader-restarted', 'same-core-fresh-api-cli-console'],
    'stopped': ['core-restart-empty-cache-and-expiry', 'restored-native-predicate',
                'all-fourteen-composition-groups', 'owned-products-endpoint-state-cleanup'],
}
EVENTS = ['ready', 'streams-ready', 'baseline', 'killed', 'outage-burst4', 'outage-burst6',
          'recovered', 'recovery-bursts', 'streams-complete', 'stopped']


def control_result(data, stage):
    if len(data) > 8192:
        raise ValueError('oversized ntpd control receipt')
    value = json.loads(data, object_pairs_hook=FORWARDING.strict_pairs)
    if stage == 'stopped':
        if type(value) is not dict or set(value) != {'version', 'stage', 'checks', 'composition'} or not CONSUMERS.valid_probe(0, json.dumps(value['composition'])):
            raise ValueError('incomplete ntpd final composition')
        control = {k: v for k, v in value.items() if k != 'composition'}
    else:
        control = value
    CORE_DRIVER.control_result(json.dumps(control).encode(), stage, CHECKS)
    return value


def qualified(report):
    try:
        if (type(report['schema']) is not int or report['schema'] != 9 or report['kind'] != KIND or
                report['product_failure_tests_executed'] is not True or report['product_failure_scope'] != SCOPE or
                report['ntpd_controller_stopped'] is not True or report['ntpd_event_order'] != EVENTS or
                set(report['revisions']) != {'core', 'console', 'conformance'} or
                any(type(v) is not str or re.fullmatch('[0-9a-f]{40}', v) is None for v in report['revisions'].values())):
            return False
        refusal = report['ntpd_forwarding_authority_refusal']
        if type(refusal.get('exit')) is not int or refusal != dict(exit=1, refused=True) or refusal['refused'] is not True:
            return False
        if len(report['ntpd_control']) != 4:
            return False
        for row, stage in zip(report['ntpd_control'], CHECKS, strict=True):
            control_result(json.dumps(row).encode(), stage)
        native = report['ntpd_native_composition']
        # These are the same actual source/VM teardown gates measured by the
        # outer three-guest runner, not a second or simulated native execution.
        native = dict(native, **{k: report[k] for k in
                      ('source_inputs_unchanged', 'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')})
        if not CONSUMERS.qualified(native) or not CORE_DRIVER.common_preservation_qualified(report):
            return False
        required = sorted({name for path in (ROOT / 'internal/readcheck').glob('*_test.go')
                           for name in re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.M)})
        component = native['probes']['independent-component-tests']
        actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', component['stdout'], re.M))
        if (component['required_tests'] != required or not required or not set(required) <= actual or
                component['stderr'] or not component['stdout'].rstrip().endswith('PASS') or
                native['candidate_revisions'] != report['revisions'] or
                json.loads(native['probes']['independent-ntpd-consumers']['stdout']) != report['ntpd_control'][-1]['composition']):
            return False
        fixed, changes = CONSUMERS.native_inputs(native)
        if native['qualified_native_inputs'] != fixed or native['native_preparation_overlap_changes'] != changes:
            return False
        traffic = dict(report['traffic'])
        for family in (4, 6):
            FORWARDING.peer_result(0, json.dumps(traffic.pop(f'ntpd-outage-burst{family}')).encode(), f'burst{family}', 32, 32)
        return (all(report.get(k) is True for k in FORWARDING.FLAGS) and
                report['profile'] == 'openbsd-7.9-amd64' and set(report['guests']) == set(FORWARDING.ROLES) and
                FORWARDING.valid_pf_versions(report['pf_version_controls'], report['pf_version_window']) and
                FORWARDING.traffic_qualified(traffic, 'long'))
    except (KeyError, TypeError, ValueError):
        return False


class NTPDProfile(CORE_DRIVER.CoreProfile):
    stream_prefix, server_mode = 'long', 'serve-long'
    target = 'ntpd reader'
    control_key, event_key = 'ntpd_control', 'ntpd_event_order'
    stopped_key = 'ntpd_controller_stopped'
    checks = CHECKS

    def roots(self):
        return (('core', CONSUMERS.CORE), ('console', CONSUMERS.CONSOLE), ('conformance', ROOT))

    def selected_inputs(self, base):
        selected = {key: {v['path']: v['sha256'] for v in rows} for key, rows in super().selected_inputs(base).items()}
        for key, rows in CONSUMERS.candidate_inputs().items():
            selected.setdefault(key, {}).update(rows)
        for name in ('tools/native-forwarding-ntpd.py', 'tools/tests/test_native_forwarding_ntpd.py'):
            path = ROOT / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('unsafe ntpd forwarding input')
            selected['conformance'][name] = FORWARDING.digest(path)
        return {key: [dict(path=p, sha256=h) for p, h in sorted(rows.items())] for key, rows in selected.items()}

    def initialize(self, report):
        report.update(schema=9, kind=KIND, product_failure_scope=SCOPE,
                      ntpd_control=[], ntpd_event_order=[], ntpd_controller_stopped=False)

    def prepare(self, vm, gateway, report):
        self.vm, self.gateway = vm, gateway
        # Never evaluate rc.d/rcctl for this ntpd profile. The standard traffic
        # row freezes base service configuration; the separate native snapshot
        # below compares the full passive process-name set before/after the
        # declared foreground fixture lifetime.
        vm.SNAPSHOTS = dict(vm.SNAPSHOTS, services="sha256 /etc/rc.conf; if test -f /etc/rc.conf.local; then sha256 /etc/rc.conf.local; else printf 'absent rc.conf.local\\n'; fi")
        native = report['ntpd_native_composition'] = {'probes': {}}
        for root, name, package in ((CONSUMERS.CONSOLE, 'console', './cmd/arxwall-console'), (ROOT, 'ntpd-check', './cmd/arxwall-ntpd-check')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o', '.tools/build/ntpd-consumer-' + name + '-openbsd-amd64', package], cwd=root, env=vm.environment() | {'GOOS':'openbsd','GOARCH':'amd64','CGO_ENABLED':'0'}, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o', '.tools/build/ntpd-consumer-readcheck.test-openbsd-amd64', './internal/readcheck'], cwd=ROOT, env=vm.environment() | {'GOOS':'openbsd','GOARCH':'amd64','CGO_ENABLED':'0'}, check=True, timeout=180)
        self.experiment = CONSUMERS.CompositionExperiment(CONSUMERS.candidate_inputs(), report['revisions'], CONSUMERS.NATIVE.STARTUP.BINDING.fetch_go(), CONSUMERS.NATIVE.PROTO.SOURCE.fetch())
        self.experiment.prepare(gateway, native)
        native['working_tree_dirty'] = any(subprocess.check_output(['git','status','--porcelain'], cwd=root) for _, root in self.roots())
        report['core_native_build'] = native
        self.experiment.prerequisites(gateway, native)
        if not native.get('independent_components_passed') or not native.get('startup_tests_passed'):
            raise ValueError('native component/startup prerequisites failed')
        # Calibrate the forwarding entry as well as the original standalone entry.
        invocation = CONSUMERS.INVOCATION + ' --forwarding'
        rc, out, err = vm.remote(gateway, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=30)
        report['ntpd_forwarding_authority_refusal'] = dict(exit=rc, refused=rc == 1 and not out and err.strip() == b'explicit owned native disposable candidates required')
        if not report['ntpd_forwarding_authority_refusal']['refused']:
            raise ValueError('forwarding controller authority refusal failed')

    def receive(self, stage, timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if os.fstat(self.out.fileno()).st_size + os.fstat(self.err.fileno()).st_size > 16384:
                raise ValueError('unbounded ntpd control output')
            head = os.pread(self.out.fileno(), 8193, self.offset)
            end = head.find(b'\n')
            if end != -1:
                value = control_result(head[:end], stage)
                self.offset += end + 1
                return value
            if len(head) > 8192 or self.process.poll() is not None:
                raise ValueError('ntpd controller ended before required acknowledgment')
            time.sleep(0.05)
        raise ValueError('ntpd controller checkpoint timeout: ' + stage)

    def start(self, vm, gateway, report):
        native = report['ntpd_native_composition']
        self.before = CONSUMERS.NATIVE.PROTO.NTP.private_snapshot(gateway, CONSUMERS.VM.snapshot)
        self.brackets = {}
        for name, script in (('before', '/home/arxwall-ntpd-protocol/probe observe'), ('utility', '/home/arxwall-ntpd/probe root')):
            rc, out, err = vm.remote(gateway, 'ulimit -c 0; ' + script, timeout=20)
            self.brackets[name] = dict(exit=rc, stdout=out.decode(), stderr=err.decode())
            if rc or err:
                raise ValueError('independent daemon pre-bracket failed')
        self.out, self.err = tempfile.TemporaryFile(), tempfile.TemporaryFile()
        self.process = subprocess.Popen(['ssh', '-F', str(gateway), 'spike', 'ulimit -c 0; exec ' + CONSUMERS.INVOCATION + ' --forwarding'], env=vm.environment(), stdin=subprocess.PIPE, stdout=self.out, stderr=self.err, start_new_session=True)
        report[self.control_key].append(self.receive('ready', 150))
        report[self.event_key].append('ready')
        native['independent_forwarding_brackets_private'] = self.brackets
        print('Native ntpd admission, finite cohort and API/CLI/Console parity passed; controller waiting for traffic.', flush=True)

    def send(self, command, stage, report):
        self.process.stdin.write((command + '\n').encode())
        self.process.stdin.flush()
        report[self.control_key].append(self.receive(stage, 120))
        report[self.event_key].append(stage)
        if stage == 'killed':
            report['product_failure_tests_executed'] = True

    def window(self, vm, configs, streams, report):
        report[self.event_key] += ['streams-ready', 'baseline']
        self.send('kill', 'killed', report)
        print('Owned ntpd pause/resume and kill passed; same Core/API/CLI/Console retain honest stale facts.', flush=True)
        for family in (4, 6):
            if any(f.done() for f in streams.values()):
                raise ValueError('stream ended before ntpd outage flow')
            report['traffic'][f'ntpd-outage-burst{family}'] = FORWARDING.peer(vm, configs['source'], f'burst{family}', 32, 32)
            if any(f.done() for f in streams.values()):
                raise ValueError('ntpd outage flow did not overlap both streams')
            report[self.event_key].append(f'outage-burst{family}')
        self.send('restart', 'recovered', report)
        if any(f.done() for f in streams.values()):
            raise ValueError('ntpd recovery did not overlap both streams')
        print('Explicit same-image reader restart restored fresh same-Core API/CLI/Console parity.', flush=True)

    def finish(self, report):
        super().finish(report)
        native = report['ntpd_native_composition']
        final = report[self.control_key][-1]['composition']
        native['probes']['independent-ntpd-consumers'] = dict(exit=self.process.returncode, stdout=json.dumps(final), stderr='')
        rc, out, err = self.vm.remote(self.gateway, 'ulimit -c 0; /home/arxwall-ntpd-protocol/probe observe', timeout=20)
        self.brackets['after'] = dict(exit=rc, stdout=out.decode(), stderr=err.decode())
        if rc or err:
            raise ValueError('independent daemon post-bracket failed')
        proto = CONSUMERS.NATIVE.PROTO
        before = proto.native_frame(self.brackets['before']['stdout'].encode())
        after = proto.native_frame(out)
        utility = proto.NTP.observation(self.brackets['utility']['stdout'].encode(), 0)['command']
        if utility['status'] != 'completed' or utility['exit'] != 0 or utility['signal'] != 0 or utility['stderr_hex']:
            raise ValueError('native fixed utility failed')
        text = proto.parse_text(bytes.fromhex(utility['stdout_hex']))
        expected = 'satisfied' if text['synced'] else 'unsatisfied'
        if not proto.agrees(before, text, after) or final['native_result'] != expected:
            raise ValueError('daemon bracket and public predicate disagreement')
        native.update(independent_native_bracket_agreement=True, native_result=expected)
        current = CONSUMERS.NATIVE.PROTO.NTP.private_snapshot(self.gateway, CONSUMERS.VM.snapshot)
        native['snapshots'] = {name: dict(before_sha256=hashlib.sha256(value).hexdigest(), after_sha256=hashlib.sha256(current[name]).hexdigest(), unchanged=value == current[name]) for name, value in self.before.items()}
        native['snapshots']['routes']['topology_unchanged'] = CONSUMERS.VM.route_topology(self.before['routes']) == CONSUMERS.VM.route_topology(current['routes'])
        native['observation_snapshot_unchanged'] = CONSUMERS.snapshots_preserved(native['snapshots'])
        fixed = native['qualified_native_inputs']
        native['native_inputs_unchanged'] = self.vm.required(self.gateway, 'sha256 -q ' + ' '.join(fixed)).decode().splitlines() == list(fixed.values())
        if not native['native_inputs_unchanged'] or not native['observation_snapshot_unchanged']:
            raise ValueError('ntpd native image or preservation mismatch')

    def qualified(self, report):
        return qualified(report)


if __name__ == '__main__':
    os.umask(0o077)
    FORWARDING.REPORT = ROOT / '.tools/native-forwarding-ntpd-report.json'
    FORWARDING.FAILURE = ROOT / '.tools/native-forwarding-ntpd-failure.json'
    try:
        initialize_native()
        CONSUMERS.NATIVE.PROTO.NTP.SNAPSHOT_PRIVATE = ROOT / '.tools/native-forwarding-ntpd-snapshots-private.json'
        CONSUMERS.NATIVE.PROTO.NTP.SNAPSHOT_PRIVATE.unlink(missing_ok=True)
        FORWARDING.run(NTPDProfile())
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native ntpd forwarding qualification failed; private diagnostics retained.')
