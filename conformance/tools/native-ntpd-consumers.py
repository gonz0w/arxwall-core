#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent actual ntpd/reader/Core/CLI/Console disposable composition."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent, ROOT.parent / 'console'
REPORT = ROOT / '.tools/native-ntpd-consumers-report.json'
FAILURE = ROOT / '.tools/native-ntpd-consumers-failure.json'
PRIVATE = ROOT / '.tools/native-ntpd-consumers-private.json'
NATIVE = VM = None
INVOCATION = '/home/arxwall-ntpd-consumers/ntpd-check --disposable --native --core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl --console /home/arxwall-ntpd-consumers/console'
KIND = 'independent-native-ntpd-admission-and-consumer-composition-not-full-m1'
ADMISSION_CHECKS = [
    'ntpd-actual-rights-round-trip-and-fixed-requester-authority-preflight',
    'ntpd-wrong-peer-primary-and-supplementary-access-refusals',
    'ntpd-authorized-malformed-and-slow-request-closure',
    'ntpd-actually-sent-rights-interlock-and-explicit-reader-recovery',
    'ntpd-mixed-wrong-peers-pinned-reads-and-refresh-cohort',
]
CHECKS = [
    'real-reader-profile-api-cli-console-and-unknown-service-health',
    'concurrent-immutable-pinned-reads',
    'paused-reader-timeout-retains-original-stale-facts',
    'resumed-reader-fresh-same-core',
    'killed-reader-stale-and-retained-interlock-refusal',
    'explicit-reconciled-reader-restart-same-core',
    'core-restart-with-dead-reader-unknown-and-old-generation-expiry',
    'restored-reader-fresh-after-empty-cache',
    'owned-products-listeners-endpoint-and-state-cleanup',
]
CHECKS = ADMISSION_CHECKS[:4] + CHECKS[:2] + ADMISSION_CHECKS[4:] + CHECKS[2:]
STARTUP_PROBES = {'startup-root-refusal', 'startup-commands-unprivileged',
                  'startup-management-unprivileged', 'startup-cli-native-composition'}
PROBES = STARTUP_PROBES | {'independent-component-tests', 'ntpd-unprivileged-controller-refusal', 'independent-ntpd-consumers'}


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


COMMON = module('consumer_common', ROOT / 'tools/native-named-checks.py')
digest = COMMON.digest


def candidate_inputs():
    selected = COMMON.candidate_inputs()
    selected['core'].update({str(p.relative_to(CORE)): digest(p) for p in NATIVE.source_files()})
    selected['conformance'].update(COMMON.inputs(ROOT, ('cmd/arxwall-ntpd-check',),
        ('tools/native-ntpd-consumers.py', 'tools/tests/test_native_ntpd_consumers.py',
         'tools/native-ntpd-admission/request.c', 'tools/native-ntpd-admission/loopclock.c')))
    return selected


def valid_admission(v):
    if type(v) is not dict or set(v) != {'fixture_preflight', 'serial_peer_refusals', 'malformed_refusals', 'idle_descriptors', 'rights', 'cohort'}:
        return False
    if v['fixture_preflight'] is not True or any(type(v[k]) is not int or v[k] != want for k, want in
            (('serial_peer_refusals', 24), ('malformed_refusals', 9), ('idle_descriptors', 5))):
        return False
    if type(v['rights']) is not list or len(v['rights']) != 2:
        return False
    for item, count in zip(v['rights'], (1, 125)):
        if type(item) is not dict or set(item) != {'sent_rights', 'disposition', 'reconciled'} or type(item['sent_rights']) is not int or item['sent_rights'] != count or item['disposition'] not in ('fail-stop', 'live-refusal') or item['reconciled'] is not True:
            return False
    c = v['cohort']
    return (type(c) is dict and set(c) == {'wrong_peers', 'pinned_reads', 'refresh_requests', 'scheduled', 'coalesced', 'throttled', 'bounded'} and
            all(type(c[k]) is int and c[k] == want for k, want in (('wrong_peers', 8), ('pinned_reads', 16), ('refresh_requests', 8))) and
            all(type(c[k]) is int and 0 <= c[k] <= 8 for k in ('scheduled', 'coalesced', 'throttled')) and
            c['scheduled'] + c['coalesced'] + c['throttled'] == 8 and c['scheduled'] + c['coalesced'] > 0 and c['throttled'] > 0 and c['bounded'] is True)


def valid_probe(exit_code, data):
    if type(exit_code) is not int or exit_code != 0 or not data or len(data) > 8192:
        return False
    try:
        def unique(pairs):
            out = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError('duplicate composition receipt field')
                out[key] = value
            return out
        v = json.loads(data, object_pairs_hook=unique)
        return (type(v) is dict and set(v) == {'version', 'kind', 'profile', 'passed', 'native_result', 'cached_reads', 'admission'} and
                type(v['version']) is int and v['version'] == 1 and v['kind'] == KIND and
                v['profile'] == 'openbsd-7.9-amd64' and v['passed'] == CHECKS and
                v['native_result'] in ('satisfied', 'unsatisfied') and type(v['cached_reads']) is int and v['cached_reads'] == 64 and valid_admission(v['admission']))
    except (ValueError, TypeError, KeyError):
        return False


def snapshots_preserved(snapshots):
    if type(snapshots) is not dict or set(snapshots) != {'config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'ntpd-files'}:
        return False
    for name, s in snapshots.items():
        if type(s) is not dict or s.get('topology_unchanged' if name == 'routes' else 'unchanged') is not True:
            return False
        if any(type(s.get(k)) is not str or not re.fullmatch('[0-9a-f]{64}', s[k]) for k in ('before_sha256', 'after_sha256')):
            return False
        if name != 'routes' and s['before_sha256'] != s['after_sha256']:
            return False
    return True


def native_inputs(report):
    # Captures are chronological. OpenBSD may relink its on-disk /bsd during
    # bootstrap; the native startup capture follows the long Go build. An older
    # probe-preparation capture must never overwrite that measured baseline.
    fixed, changes = {}, {}
    for name in ('ntpd_native_sha256', 'ntpd_protocol_native_sha256',
                 'composition_native_sha256', 'startup_native_sha256'):
        for path, value in report[name].items():
            if path in fixed and fixed[path] != value:
                if path != '/bsd':
                    raise ValueError('conflicting immutable native input')
                changes[path] = dict(earlier_sha256=fixed[path], baseline_sha256=value)
            fixed[path] = value
    fixed.update({'/home/arxwall-ntpd-consumers/' + name: value
                  for name, value in report['consumer_binary_sha256'].items()})
    return fixed, changes


def qualified(report):
    try:
        flags = ('independent_components_passed', 'source_inputs_unchanged', 'bootstrap_key_rejected',
                 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged', 'startup_tests_passed',
                 'release_manifest_native_signature_verified', 'release_installed_imsg_and_manual_match',
                 'ntpd_native_profile_verified', 'ntpd_static_image_dependency_audit',
                 'independent_native_bracket_agreement', 'native_inputs_unchanged')
        p = report['probes']
        if not all(report.get(k) is True for k in flags) or report.get('kind') != KIND or report.get('working_tree_dirty') is not False:
            return False
        if not snapshots_preserved(report.get('snapshots')) or set(p) != PROBES or report.get('service_snapshot_kind') != 'passive-accounting-name-set':
            return False
        for name in STARTUP_PROBES | {'independent-component-tests'}:
            if p[name].get('passed') is not True or type(p[name].get('exit')) is not int or p[name]['exit'] != 0:
                return False
        if type(p['ntpd-unprivileged-controller-refusal']['exit']) is not int or p['ntpd-unprivileged-controller-refusal']['exit'] != 1 or p['ntpd-unprivileged-controller-refusal']['refused'] is not True:
            return False
        result = p['independent-ntpd-consumers']
        return result['stderr'] == '' and valid_probe(result['exit'], result['stdout']) and report['native_result'] == json.loads(result['stdout'])['native_result']
    except (KeyError, TypeError, ValueError):
        return False


class CompositionExperiment:
    def __init__(self, selected, revisions, archive, release):
        self.selected, self.revisions, self.archive, self.release = selected, revisions, archive, release

    def source_hashes(self):
        if candidate_inputs() != self.selected:
            raise ValueError('candidate changed after selection')
        return self.selected['core']

    def archive_source(self):
        return NATIVE.STARTUP.source_archive()

    def composition_script(self):
        return NATIVE.STARTUP.StartupExperiment.composition_script(self)

    def prepare(self, config, report):
        original = VM.remote
        def preparation(config, script, data=None, timeout=30):
            return VM.command(['ssh', '-oConnectTimeout=15', '-F', str(config), 'spike', script], timeout, data)
        VM.remote = preparation
        try:
            self._prepare(config, report)
        finally:
            VM.remote = original

    def _prepare(self, config, report):
        NATIVE.PROTO.ProtocolExperiment(self.release).prepare(config, report)
        VM.required(config, '''set -eu
install -d -m 755 /home/arxwall-ntpd-consumers /home/arxwall-ntpd-consumers/internal/readcheck /home/arxwall-ntpd-consumers/testdata
install -d -o 0 -g 65534 -m 710 /var/run/arxwall-ntpd-status
''')
        for relative, dest in (('native/ntpd-status/reader.c', 'reader.c'),
                               ('tools/native-ntpd-status/kernel-oracle.c', 'kernel-oracle.c')):
            VM.required(config, 'cat > /home/arxwall-ntpd-consumers/' + dest, (CORE / relative).read_bytes())
        VM.required(config, '''set -eu
cc -Wall -Wextra -Werror -O2 -static -I/home/arxwall-ntpd-protocol -o /usr/libexec/arxwall-ntpd-status /home/arxwall-ntpd-consumers/reader.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-ntpd-consumers/kernel-oracle /home/arxwall-ntpd-consumers/kernel-oracle.c
chown 0:0 /usr/libexec/arxwall-ntpd-status
chmod 555 /usr/libexec/arxwall-ntpd-status /home/arxwall-ntpd-consumers/kernel-oracle
''', timeout=180)
        VM.required(config, 'cat > /home/arxwall-ntpd-consumers/admission-request.c',
                    (ROOT / 'tools/native-ntpd-admission/request.c').read_bytes())
        VM.required(config, 'cc -Wall -Wextra -Werror -O2 -o /home/arxwall-ntpd-consumers/admission-request /home/arxwall-ntpd-consumers/admission-request.c; chmod 555 /home/arxwall-ntpd-consumers/admission-request', timeout=120)
        preflight = VM.required(config, 'ulimit -c 0; /home/arxwall-ntpd-consumers/admission-request selftest', timeout=10)
        if json.loads(preflight) != dict(version=1, kind='ntpd-admission-rights-preflight', one_round_trip=True,
                                         rights_125_round_trip=True, rights_128_e2big=True):
            raise ValueError('native admission fixture preparation failed')
        if not NATIVE.static_reader_image(VM.required(config, '/bin/cat /usr/libexec/arxwall-ntpd-status')):
            raise ValueError('unexpected production reader dependency profile')
        report['ntpd_static_image_dependency_audit'] = True
        NATIVE.STARTUP.StartupExperiment.prepare(self, config, report)
        report.update(kind=KIND, candidate_inputs=self.selected, candidate_revisions=self.revisions,
                      service_snapshot_kind='passive-accounting-name-set', preparation_ssh_connect_seconds=15)
        report['consumer_binary_sha256'], report['consumer_build_info'] = {}, {}
        for root, name in ((CONSOLE, 'console'), (ROOT, 'ntpd-check'), (ROOT, 'readcheck.test')):
            source = root / '.tools/build' / ('ntpd-consumer-' + name + '-openbsd-amd64')
            dest = '/home/arxwall-ntpd-consumers/' + name
            VM.required(config, 'cat > ' + dest, source.read_bytes(), timeout=180)
            if VM.required(config, 'sha256 -q ' + dest).decode().strip() != digest(source):
                raise ValueError('staged consumer integrity failure')
            VM.required(config, 'chmod 555 ' + dest)
            report['consumer_binary_sha256'][name] = digest(source)
            report['consumer_build_info'][name] = subprocess.check_output(
                ['sh', 'tools/go.sh', 'version', '-m', str(source)], cwd=root, text=True).splitlines()
            print('Staged independent consumer: ' + name, flush=True)
        source = ROOT / 'testdata/management-v1-examples.json'
        dest = '/home/arxwall-ntpd-consumers/testdata/management-v1-examples.json'
        VM.required(config, 'cat > ' + dest, source.read_bytes())
        VM.required(config, 'chmod 644 ' + dest)
        if VM.required(config, 'sha256 -q ' + dest).decode().strip() != digest(source):
            raise ValueError('staged public fixture integrity failure')
        paths = ('/usr/libexec/arxwall-ntpd-status', '/home/arxwall-ntpd-consumers/kernel-oracle',
                 '/home/arxwall-ntpd-consumers/admission-request')
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
        if len(hashes) != len(paths):
            raise ValueError('missing native composition hashes')
        report['composition_native_sha256'] = dict(zip(paths, hashes, strict=True))
        fixed, changes = native_inputs(report)
        report['qualified_native_inputs'], report['native_preparation_overlap_changes'] = fixed, changes
        (ROOT / '.tools/native-ntpd-consumers-prepared-private.json').write_text(json.dumps(report, indent=2) + '\n')
        if VM.required(config, 'sha256 -q ' + ' '.join(fixed)).decode().splitlines() != list(fixed.values()):
            raise ValueError('native images differ before observation baseline')

    def prerequisites(self, config, report):
        NATIVE.STARTUP.StartupExperiment.probe(self, config, report)
        required = {name for p in (ROOT / 'internal/readcheck').glob('*_test.go') for name in
                    re.findall(r'^func ((?:Test|Fuzz)\w+)\(', p.read_text(), re.M)}
        rc, out, err = VM.remote(config, "ulimit -c 0; su -m nobody -c 'cd /home/arxwall-ntpd-consumers/internal/readcheck; exec /home/arxwall-ntpd-consumers/readcheck.test -test.v -test.timeout=180s'", timeout=210)
        actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', out.decode(), re.M))
        passed = type(rc) is int and rc == 0 and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')
        report['probes']['independent-component-tests'] = dict(exit=rc, passed=passed, required_tests=sorted(required), stdout=out.decode(), stderr=err.decode())
        report['independent_components_passed'] = passed
        print('Independent component groups: ' + str(passed), flush=True)
        invocation = INVOCATION
        rc, out, err = VM.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=30)
        report['probes']['ntpd-unprivileged-controller-refusal'] = dict(exit=rc, refused=rc == 1 and out == b'' and err.strip() == b'explicit owned native disposable candidates required')
    def probe(self, config, report):
        self.prerequisites(config, report)
        invocation = INVOCATION
        private = {}
        try:
            for name, script, timeout in (
                ('before', '/home/arxwall-ntpd-protocol/probe observe', 20),
                ('utility', '/home/arxwall-ntpd/probe root', 20),
                ('composition', invocation, 450),
                ('after', '/home/arxwall-ntpd-protocol/probe observe', 20)):
                rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=timeout)
                private[name] = dict(exit=rc, stdout=out.decode(errors='replace'), stderr=err.decode(errors='replace'))
                if name == 'composition':
                    report['probes']['independent-ntpd-consumers'] = private[name]
                if rc or err:
                    raise ValueError('independent ntpd composition operation failed: ' + name)
                print('Independent ntpd ' + name + ': completed', flush=True)
            result = private['composition']
            if not valid_probe(result['exit'], result['stdout']):
                raise ValueError('incomplete mandatory consumer stages')
            before = NATIVE.PROTO.native_frame(private['before']['stdout'].encode())
            after = NATIVE.PROTO.native_frame(private['after']['stdout'].encode())
            utility = NATIVE.PROTO.NTP.observation(private['utility']['stdout'].encode(), 0)['command']
            if utility['status'] != 'completed' or utility['exit'] != 0 or utility['signal'] != 0 or utility['stderr_hex']:
                raise ValueError('native fixed utility failure')
            text = NATIVE.PROTO.parse_text(bytes.fromhex(utility['stdout_hex']))
            expected = 'satisfied' if text['synced'] else 'unsatisfied'
            if not NATIVE.PROTO.agrees(before, text, after) or json.loads(result['stdout'])['native_result'] != expected:
                raise ValueError('independent actual daemon/public predicate disagreement')
            report.update(independent_native_bracket_agreement=True, native_result=expected)
            fixed = report['qualified_native_inputs']
            actual = VM.required(config, 'sha256 -q ' + ' '.join(fixed)).decode().splitlines()
            if actual != list(fixed.values()):
                private['native_integrity_mismatch_paths'] = [path for (path, expected), observed in zip(fixed.items(), actual) if expected != observed]
                raise ValueError('native composition inputs changed')
            report['native_inputs_unchanged'] = True
        finally:
            PRIVATE.write_text(json.dumps(private, indent=2) + '\n')
            PRIVATE.chmod(0o600)


LOOP_DIR = '/home/arxwall-loopclock'
LOOP_FILES = (LOOP_DIR + '/loopclock', LOOP_DIR + '/ntpd.conf', '/usr/sbin/ntpd')
SYNC_LINE = b'1/1 peers valid, clock synced, stratum 2\n'


def synchronized_report(report):
    fixed = report.get('qualified_native_inputs', {})
    return (qualified(report) and report.get('native_result') == 'satisfied'
            and report.get('loopback_ready_before_baseline') is True
            and report.get('loopback_ready_after_checks') is True
            and isinstance(fixed, dict) and all(
                re.fullmatch('[0-9a-f]{64}', str(fixed.get(path))) for path in LOOP_FILES))


class SynchronizedExperiment(CompositionExperiment):
    def prepare(self, config, report):
        if not self.selected['conformance'].get('tools/native-ntpd-admission/loopclock.c'):
            raise ValueError('unbound clock fixture')
        source = (ROOT / 'tools/native-ntpd-admission/loopclock.c').read_bytes()
        print('Preparing guest-only clock reference before observation.', flush=True)
        VM.required(config, """set -eu
test "$(uname -srm)" = 'OpenBSD 7.9 amd64'
test ! -e /home/arxwall-loopclock
install -d -m 700 /home/arxwall-loopclock
cd /home/arxwall-loopclock
cat > loopclock.c
cc -Wall -Wextra -Werror -O2 -o loopclock loopclock.c
echo 'server 127.0.0.1' > ntpd.conf
/usr/sbin/ntpd -n -f /home/arxwall-loopclock/ntpd.conf
/usr/sbin/rcctl stop ntpd
./loopclock --disposable-loopback
/usr/sbin/ntpd -f /home/arxwall-loopclock/ntpd.conf
""", source, timeout=120)
        import time
        deadline = time.monotonic() + 900
        super().prepare(config, report)
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(LOOP_FILES)).decode().splitlines()
        report['qualified_native_inputs'].update(zip(LOOP_FILES, hashes, strict=True))
        while time.monotonic() < deadline:
            if self.ready(config):
                report['loopback_ready_before_baseline'] = True
                print('Guest ntpd reports one valid peer and synchronized stratum 2.', flush=True)
                return
            time.sleep(10)
        raise ValueError('no synchronized loopback status before deadline')

    @staticmethod
    def ready(config):
        return VM.required(config, 'pgrep -x loopclock >/dev/null && /usr/sbin/ntpctl -s status',
                           timeout=10) == SYNC_LINE

    def probe(self, config, report):
        super().probe(config, report)
        report['loopback_ready_after_checks'] = self.ready(config)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--synchronized-loopback', action='store_true')
    sync = parser.parse_args().synchronized_loopback
    if sync:
        REPORT = ROOT / '.tools/native-ntpd-synchronized-report.json'
        FAILURE = ROOT / '.tools/native-ntpd-synchronized-failure.json'
        PRIVATE = ROOT / '.tools/native-ntpd-synchronized-private.json'
    os.umask(0o077)
    try:
        for path in (REPORT, FAILURE, PRIVATE):
            path.unlink(missing_ok=True)
        NATIVE = module('native_ntpd_component', CORE / 'tools/native-ntpd-status.py')
        VM = NATIVE.VM
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all candidates before native composition')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = candidate_inputs()
        env = VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name, package in ((CONSOLE, 'console', './cmd/arxwall-console'), (ROOT, 'ntpd-check', './cmd/arxwall-ntpd-check')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o', '.tools/build/ntpd-consumer-' + name + '-openbsd-amd64', package], cwd=root, env=env, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o', '.tools/build/ntpd-consumer-readcheck.test-openbsd-amd64', './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        NATIVE.PROTO.NTP.SNAPSHOT_PRIVATE = ROOT / '.tools/native-ntpd-consumers-snapshots-private.json'
        NATIVE.PROTO.NTP.SNAPSHOT_PRIVATE.unlink(missing_ok=True)
        original = VM.snapshot
        VM.snapshot = lambda config: NATIVE.PROTO.NTP.private_snapshot(config, original)
        experiment = (SynchronizedExperiment if sync else CompositionExperiment)(selected, revisions, NATIVE.STARTUP.BINDING.fetch_go(), NATIVE.PROTO.SOURCE.fetch())
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = (candidate_inputs() == selected and report['source_sha256'] == selected['core'] and
                                            report['candidate_inputs'] == selected and report['candidate_revisions'] == revisions)
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not (synchronized_report(report) if sync else qualified(report)):
            raise ValueError('incomplete independent ntpd qualification')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Independent native ntpd composition failed; private diagnostics retained, no qualification claimed.')
