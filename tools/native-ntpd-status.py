#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify the reviewed ntpd component only in the owned isolated native VM."""
import io
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import struct
import tarfile

ROOT = Path(__file__).resolve().parents[1]
# Keep the independent oracle and authenticated release-input implementation.
import importlib.util


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


PROTO = module('ntpd_protocol', 'tools/native-ntpd-protocol.py')
STARTUP = module('ntpd_startup', 'tools/native-startup.py')
SERVICE = module('ntpd_elf', 'tools/native-service-observations.py')
VM = PROTO.VM
STARTUP.VM = VM
REPORT = ROOT / '.tools/native-ntpd-status-report.json'
FAILURE = ROOT / '.tools/native-ntpd-status-failure.json'
PRIVATE = ROOT / '.tools/native-ntpd-status-private.json'
PREPARATION = ROOT / '.tools/native-ntpd-status-preparation-private.json'
KIND = 'native-ntpd-status-component-not-independent-conformance-or-m1'
C_FILES = ('native/ntpd-status/reader.c', 'tools/native-ntpd-status/reader-fixture.c',
           'tools/native-ntpd-status/fixture.c', 'tools/native-ntpd-status/kernel-oracle.c')
SOURCE_KEYS = (*C_FILES, 'tools/native-ntpd-status.py', 'tools/native-ntpd-status/probe/probe.go', 'tools/native-ntpd-status/probe/probe_test.go',
               'tools/tests/test_native_ntpd_status.py', 'tools/native-service-observations.py',
               'tools/native-startup.py', 'tools/native-bindings.py')
NATIVE_KEYS = ('/usr/libexec/arxwall-ntpd-status', *('/home/arxwall-ntpd-status/'+name for name in
               ('reader-fixture', 'fixture', 'kernel-oracle', 'probe', 'request', 'client.test', 'cache.test', 'probe.test')),
               '/usr/include/sys/sysctl.h', '/usr/include/sys/proc.h', '/usr/include/sys/pledge.h', '/usr/bin/fstat')
STARTUP_PROBES = {'startup-root-refusal', 'startup-commands-unprivileged', 'startup-management-unprivileged', 'startup-cli-native-composition'}
SELFTEST = {'version': 1, 'initialization_cases': 1, 'native_cases': 27, 'admission_cases': 12, 'confinement_cases': 7,
            'actual_right_send': True, 'owned_children_reaped': True}
COMPOSITION = {'real-profile-admission-native-api-cli', 'cached-concurrent-pinned-reads',
               'client-timeout-stale-and-resume', 'kill-interlock-explicit-restart-same-core',
               'owned-cleanup-no-helper-survivors', 'actually-sent-caller-right-refused',
               'synthetic-startup-refusals', 'native-core-identity-refusals'} | {
                   'synthetic-native-'+case+'-stale-fail-stop' for case in
                   ('wrong-operation', 'wrong-length', 'duplicate', 'eof', 'stall', 'rights')}


def source_files():
    paths = sorted(set(STARTUP.source_files() + PROTO.source_files() + [ROOT / p for p in SOURCE_KEYS]))
    for path in paths:
        if path.is_symlink() or not path.is_file() or any(
                parent.is_symlink() for parent in path.parents if parent == ROOT or parent.is_relative_to(ROOT)):
            raise ValueError('invalid ntpd component source closure')
    return paths


def archive():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w') as bundle:
        for path in source_files():
            bundle.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return buffer.getvalue()


def suite(directory):
    return {name for path in (ROOT / directory).glob('*_test.go') for name in
            re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.MULTILINE)}


def static_reader_image(data):
    return type(data) is bytes and len(data) >= 64 and struct.unpack_from('<H', data, 16)[0] == 3 and \
        SERVICE.ps_without_external_dependencies(data)


class Experiment(STARTUP.StartupExperiment):
    def __init__(self, go_archive, release):
        super().__init__(go_archive)
        self.release = release

    def source_hashes(self):
        return {str(p.relative_to(ROOT)): VM.digest(p) for p in source_files()}

    def archive_source(self):
        return archive()

    def prepare(self, config, report):
        # Preparation transport only: no retry and no product deadline changes.
        original = VM.remote
        steps = []

        def preparation_remote(config, script, data=None, timeout=30):
            steps.append({'step': len(steps)+1, 'script_sha256': hashlib.sha256(script.encode()).hexdigest()})
            PREPARATION.write_text(json.dumps({'source_revision': report.get('source_revision'), 'steps': steps}, indent=2)+'\n')
            PREPARATION.chmod(0o600)
            return VM.command(['ssh', '-oConnectTimeout=15', '-F', str(config), 'spike', script], timeout, data)

        VM.remote = preparation_remote
        try:
            self._prepare(config, report)
            report['ntpd_preparation_ssh_connect_seconds'] = 15
        except (OSError, ValueError, subprocess.SubprocessError):
            failed = VM.LAST_COMMAND
            # This separate bounded log read cannot turn a failed attempt into
            # success. Preserve the original failed command, never replay it.
            try:
                rc, out, err = VM.command(['ssh', '-oConnectTimeout=30', '-F', str(config), 'spike',
                                           '/usr/bin/tail -40 /var/log/authlog'], timeout=40)
                diagnostic = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
            except (OSError, ValueError, subprocess.SubprocessError):
                diagnostic = {'incomplete': True}
            try:
                PREPARATION.write_text(json.dumps({'source_revision': report.get('source_revision'),
                    'steps': steps, 'failed_command': failed,
                    'diagnostic': diagnostic}, indent=2)+'\n')
                PREPARATION.chmod(0o600)
            except OSError:
                pass  # An unavailable diagnostic cannot replace the original failure.
            finally:
                VM.LAST_COMMAND = failed
            raise
        finally:
            VM.remote = original

    def _prepare(self, config, report):
        print('Verifying release inputs and compiling independent native oracles.', flush=True)
        PROTO.ProtocolExperiment(self.release).prepare(config, report)
        VM.required(config, '''set -eu
install -d -m 755 /home/arxwall-ntpd-status /home/arxwall-ntpd-status/src/native/ntpd-status /home/arxwall-ntpd-status/src/tools/native-ntpd-status
install -d -o 0 -g 65534 -m 710 /var/run/arxwall-ntpd-status
''')
        for name in C_FILES:
            VM.required(config, 'cat > /home/arxwall-ntpd-status/src/' + name, (ROOT / name).read_bytes())
        # Compile C first so a header/ABI/build refusal does not wait for Go.
        print('Compiling static ntpd reader and bounded C fixtures.', flush=True)
        VM.required(config, '''set -eu
cd /home/arxwall-ntpd-status/src
cc -Wall -Wextra -Werror -O2 -static -I/home/arxwall-ntpd-protocol -o /usr/libexec/arxwall-ntpd-status native/ntpd-status/reader.c
cc -Wall -Wextra -Werror -O2 -static -I/home/arxwall-ntpd-protocol -o /home/arxwall-ntpd-status/reader-fixture tools/native-ntpd-status/reader-fixture.c
cc -Wall -Wextra -Werror -O2 -I/home/arxwall-ntpd-protocol -o /home/arxwall-ntpd-status/fixture tools/native-ntpd-status/fixture.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-ntpd-status/kernel-oracle tools/native-ntpd-status/kernel-oracle.c
chown 0:0 /usr/libexec/arxwall-ntpd-status
chmod 555 /usr/libexec/arxwall-ntpd-status /home/arxwall-ntpd-status/reader-fixture /home/arxwall-ntpd-status/fixture /home/arxwall-ntpd-status/kernel-oracle
''', timeout=180)
        image = VM.required(config, '/bin/cat /usr/libexec/arxwall-ntpd-status', timeout=30)
        if not static_reader_image(image):
            raise ValueError('reader is not a reviewed dependency-free static image')
        report['ntpd_static_image_dependency_audit'] = True
        if VM.required(config, '/home/arxwall-ntpd-status/fixture initialization-selftest', timeout=10):
            raise ValueError('unexpected initialization selftest output')
        report['ntpd_initialization_selftest_passed'] = True
        super().prepare(config, report)
        VM.required(config, '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go build -trimpath -buildvcs=false -o /home/arxwall-ntpd-status/probe ./tools/native-ntpd-status/probe
cp /home/arxwall-ntpd-status/probe /home/arxwall-ntpd-status/request
go test -c -trimpath -buildvcs=false -o /home/arxwall-ntpd-status/client.test ./internal/ntpdstatus
go test -c -trimpath -buildvcs=false -o /home/arxwall-ntpd-status/cache.test ./internal/observation
go test -c -trimpath -buildvcs=false -o /home/arxwall-ntpd-status/probe.test ./tools/native-ntpd-status/probe
chmod 555 /home/arxwall-ntpd-status/probe /home/arxwall-ntpd-status/request /home/arxwall-ntpd-status/client.test /home/arxwall-ntpd-status/cache.test /home/arxwall-ntpd-status/probe.test
''', timeout=600)
        files = NATIVE_KEYS
        hashes = VM.required(config, 'sha256 -q '+' '.join(files)).decode().splitlines()
        if len(hashes) != len(files) or any(not re.fullmatch('[0-9a-f]{64}', value) for value in hashes):
            raise ValueError('invalid ntpd component native inputs')
        report['ntpd_component_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['kind'] = KIND

    def probe(self, config, report):
        # Existing complete startup/management/CLI suites still run at their
        # actual identities; no extra process persists across snapshots.
        super().probe(config, report)
        private = {}
        try:
            scripts = {
                'transport-cache-tests': "cd /home/arxwall-startup/src; su -m nobody -c '/home/arxwall-ntpd-status/client.test -test.v -test.timeout=60s'; su -m nobody -c '/home/arxwall-ntpd-status/cache.test -test.v -test.timeout=90s'; su -m nobody -c '/home/arxwall-ntpd-status/probe.test -test.v -test.timeout=30s'",
                'c-selftest': '/home/arxwall-ntpd-status/fixture selftest',
                'before': '/home/arxwall-ntpd-protocol/probe observe',
                'utility': '/home/arxwall-ntpd/probe root',
                'composition': '/home/arxwall-ntpd-status/probe',
                'after': '/home/arxwall-ntpd-protocol/probe observe',
            }
            for name, script in scripts.items():
                rc, out, err = VM.remote(config, 'set -eu; ulimit -c 0; '+script, timeout=360)
                private[name] = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
                if rc or err:
                    raise ValueError('ntpd component '+name+' failed')
                print('ntpd component '+name+': completed.', flush=True)
            passed = set(re.findall(r'^--- PASS: (\w+) \(', private['transport-cache-tests']['stdout'], re.MULTILINE))
            required = suite('internal/ntpdstatus') | suite('internal/observation') | suite('tools/native-ntpd-status/probe')
            if not required <= passed:
                raise ValueError('missing native client/cache/fixture test')
            actual = PROTO.NTP.frame(private['c-selftest']['stdout'].encode())
            if actual != SELFTEST or any(type(actual[k]) is not type(v) for k, v in SELFTEST.items()):
                raise ValueError('incomplete C transport/confinement tests')
            lines = private['composition']['stdout'].splitlines()
            if {line[5:] for line in lines if line.startswith('PASS ')} != COMPOSITION:
                raise ValueError('incomplete product composition')
            objects = [json.loads(line) for line in lines if line.startswith('{')]
            if len(objects) != 1 or not PROTO.NTP.keys(objects[0], 'version native_result cached_reads idle_descriptors'):
                raise ValueError('unexpected product composition summary')
            measured = objects[0]
            if type(measured['version']) is not int or measured['version'] != 1 or \
                    type(measured['cached_reads']) is not int or measured['cached_reads'] != 64 or \
                    type(measured['idle_descriptors']) is not int or measured['idle_descriptors'] != 5:
                raise ValueError('invalid product composition bounds')
            before = PROTO.native_frame(private['before']['stdout'].encode())
            after = PROTO.native_frame(private['after']['stdout'].encode())
            command = PROTO.NTP.observation(private['utility']['stdout'].encode(), 0)['command']
            if command['status'] != 'completed' or command['exit'] != 0 or command['signal'] != 0 or command['stderr_hex']:
                raise ValueError('reference utility failure')
            text = PROTO.parse_text(bytes.fromhex(command['stdout_hex']))
            if not PROTO.agrees(before, text, after) or measured['native_result'] != ('satisfied' if text['synced'] else 'unsatisfied'):
                raise ValueError('independent native/public predicate disagreement')
            # Product entry refuses extra arguments and actual unprivileged
            # entry silently. Success no-arg startup is qualified by composition.
            refusals = ('/usr/libexec/arxwall-ntpd-status unknown',
                        '/usr/libexec/arxwall-ntpd-status extra extra',
                        "su -m nobody -c /usr/libexec/arxwall-ntpd-status")
            for script in refusals:
                rc, out, err = VM.remote(config, 'ulimit -c 0; '+script, timeout=10)
                if rc != 1 or out or err:
                    raise ValueError('product entry refusal failed')
            fixed = {**report['ntpd_component_native_sha256'], **report['ntpd_protocol_native_sha256'],
                     **report['startup_native_sha256']}
            actual = VM.required(config, 'sha256 -q '+' '.join(fixed)).decode().splitlines()
            if actual != list(fixed.values()) or not self.source_hashes().items() <= report['source_sha256'].items():
                raise ValueError('component inputs changed during execution')
            report.update(ntpd_component_passed=True, ntpd_component_selftest=SELFTEST,
                          ntpd_component_checks=sorted(COMPOSITION), ntpd_native_predicate_agreement=True,
                          ntpd_native_result=measured['native_result'], ntpd_cached_read_count=64,
                          ntpd_idle_descriptor_count=5, ntpd_product_refusals=3,
                          ntpd_native_suite_names=sorted(required), ntpd_component_inputs_unchanged=True)
        finally:
            PRIVATE.write_text(json.dumps(private, indent=2)+'\n')
            PRIVATE.chmod(0o600)


def qualified(value):
    if type(value) is not dict or value.get('kind') != KIND or value.get('working_tree_dirty') is not False or \
            type(value.get('source_revision')) is not str or not re.fullmatch('[0-9a-f]{40}', value['source_revision']):
        return False
    for key in ('bootstrap_key_rejected', 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged',
                'startup_tests_passed', 'ntpd_static_image_dependency_audit', 'ntpd_initialization_selftest_passed', 'release_manifest_native_signature_verified',
                'release_installed_imsg_and_manual_match', 'ntpd_component_passed', 'ntpd_native_predicate_agreement',
                'ntpd_component_inputs_unchanged'):
        if value.get(key) is not True:
            return False
    if value.get('release_source_pins') != PROTO.SOURCE.PIN or value.get('ntpd_component_selftest') != SELFTEST or \
            any(type(value['ntpd_component_selftest'].get(k)) is not type(v) for k, v in SELFTEST.items()) or \
            value.get('ntpd_component_checks') != sorted(COMPOSITION) or \
            value.get('ntpd_native_result') not in ('satisfied', 'unsatisfied'):
        return False
    for key, expected in (('ntpd_cached_read_count', 64), ('ntpd_idle_descriptor_count', 5), ('ntpd_product_refusals', 3), ('ntpd_preparation_ssh_connect_seconds', 15)):
        if type(value.get(key)) is not int or value[key] != expected:
            return False
    sources = value.get('source_sha256')
    native = value.get('ntpd_component_native_sha256')
    if type(sources) is not dict or not {str(p.relative_to(ROOT)) for p in source_files()} <= sources.keys() or type(native) is not dict or set(native) != set(NATIVE_KEYS) or any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v)
                                                                for v in [*sources.values(), *native.values()]):
        return False
    probes = value.get('probes')
    if type(probes) is not dict or set(probes) != STARTUP_PROBES or any(
            type(probe) is not dict or probe.get('passed') is not True or type(probe.get('exit')) is not int or probe['exit'] != 0
            for probe in probes.values()):
        return False
    protocol = value.get('ntpd_protocol_native_sha256')
    if type(protocol) is not dict or set(protocol) != set(PROTO.NATIVE_KEYS) or any(
            type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v) for v in protocol.values()):
        return False
    for name in ('ntpd.h', 'ntp.h', 'log.h'):
        if protocol['/home/arxwall-ntpd-protocol/'+name] != PROTO.SOURCE.PIN['files']['usr.sbin/ntpd/'+name]:
            return False
    if protocol['/usr/include/imsg.h'] != PROTO.SOURCE.PIN['files']['lib/libutil/imsg.h'] or protocol['/etc/signify/openbsd-79-base.pub'] != PROTO.SOURCE.PIN['public_key_sha256']:
        return False
    startup = value.get('startup_native_sha256')
    if type(startup) is not dict or len(startup) != 7 or any(
            type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v) for v in startup.values()) or \
            not {'/home/arxwall-startup/arxwall-core', '/home/arxwall-startup/arxwallctl', '/bsd'} <= startup.keys():
        return False
    if value.get('native_go_version') != 'go version '+STARTUP.BINDING.GO['version']+' openbsd/amd64' or \
            value.get('go_archive_sha256') != STARTUP.BINDING.GO['artifacts']['openbsd_amd64']['sha256']:
        return False
    required = sorted(suite('internal/ntpdstatus') | suite('internal/observation') | suite('tools/native-ntpd-status/probe'))
    if value.get('ntpd_native_suite_names') != required:
        return False
    snapshots = value.get('snapshots')
    if not PROTO.NTP.keys(snapshots, 'config-files pf-rules forwarding routes services ntpd-files'):
        return False
    for name, snapshot in snapshots.items():
        if type(snapshot) is not dict or snapshot.get('topology_unchanged' if name == 'routes' else 'unchanged') is not True or \
                any(type(snapshot.get(k)) is not str or not re.fullmatch('[0-9a-f]{64}', snapshot[k]) for k in ('before_sha256', 'after_sha256')) or \
                name != 'routes' and snapshot['before_sha256'] != snapshot['after_sha256']:
            return False
    return True


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the component candidate before native execution')
        for path in (REPORT, FAILURE, PRIVATE):
            path.unlink(missing_ok=True)
        PROTO.NTP.SNAPSHOT_PRIVATE = ROOT / '.tools/native-ntpd-status-snapshots-private.json'
        PROTO.NTP.SNAPSHOT_PRIVATE.unlink(missing_ok=True)
        original = VM.snapshot
        VM.snapshot = lambda config: PROTO.NTP.private_snapshot(config, original)
        VM.run(None, Experiment(STARTUP.BINDING.fetch_go(), PROTO.SOURCE.fetch()), REPORT, FAILURE)
        if not qualified(json.loads(REPORT.read_text())):
            raise ValueError('incomplete ntpd status component receipt')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native ntpd component failed; private artifacts retained, no qualification claimed.')
