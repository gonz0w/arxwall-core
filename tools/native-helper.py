#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify the PF-only helper in an isolated disposable OpenBSD snapshot."""
import argparse
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_bindings', ROOT / 'tools/native-bindings.py')
BINDING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BINDING)
VM = BINDING.VM
REPORT = ROOT / '.tools/native-helper-report.json'
FAILURE = ROOT / '.tools/native-helper-failure.json'

KIND = 'native-pf-read-helper-component-not-m1-acceptance'
BINDING_TESTS = ['TestNativePeerIdentity', 'TestNativeConfinement',
                 'TestPFRulesLifecycleAndPrecision', 'TestPFRulesFailureCleanup',
                 'TestPFRulesBudgets', 'TestPFRulesOwnedDescriptorRefusals',
                 'TestPFZeroValueCannotUseStdin', 'FuzzPFRules']
HELPER_TESTS = ['TestNativePFHelper', 'TestNativePermanentPrivilegeDrop',
                'TestNativeSocketParentRefusals', 'TestNativeClientBoundary',
                'TestCallerDeniedBeforeReadOrExecution', 'TestInvalidRequestsNeverReadPF',
                'TestPassedDescriptorIsClosedAndRejected', 'TestNativeFailureHasNoFabricatedFacts',
                'TestIdleConnectionHasBoundedDeadline', 'TestWatchdogKillsStalledHelper',
                'TestDescriptorCleanupErrorsAreFatalAndStillCloseOtherRights']
WATCHDOG_CASES = ['TestWatchdogKillsStalledHelper/read', 'TestWatchdogKillsStalledHelper/ancillary']
REQUIRED_FLAGS = ('binding_tests_passed', 'helper_tests_passed', 'source_inputs_unchanged',
                  'observation_snapshot_unchanged', 'bootstrap_key_rejected',
                  'vm_teardown', 'baseline_unchanged')
# The fixed C probe emits exactly one line. Reject duplicate keys and extra output.
READONLY_RESULT = ('{"readonly_mutation_denied":true,"counter_clear_denied":true,'
                   '"enabled_unchanged":true,"pf_pledge_rule_read_denied":true}\n')


def qualified(report):
    if not isinstance(report, dict) or report.get('working_tree_dirty') is not False or any(
            report.get(key) is not True for key in REQUIRED_FLAGS):
        return False
    probes = report.get('probes')
    if report.get('kind') != KIND or not isinstance(probes, dict) or set(probes) != {
            'binding-tests', 'helper-tests', 'readonly-descriptor'}:
        return False
    for key, names in (('binding-tests', BINDING_TESTS), ('helper-tests', HELPER_TESTS + WATCHDOG_CASES),
                       ('readonly-descriptor', ())):
        probe = probes.get(key)
        if not isinstance(probe, dict) or type(probe.get('exit')) is not int or probe['exit'] != 0:
            return False
        output = probe.get('stdout')
        if not isinstance(output, str) or probe.get('stderr') != '':
            return False
        if key == 'readonly-descriptor':
            if output != READONLY_RESULT:
                return False
            continue
        outcomes = re.findall(r'^ *--- (PASS|SKIP|FAIL): (\S+) \([0-9]+(?:\.[0-9]+)?s\)$', output, re.M)
        for name in names:
            if [status for status, test in outcomes if test == name] != ['PASS']:
                return False
    return True


def helper_files():
    paths = [ROOT / 'internal/pfhelper', ROOT / 'tools/native-helper']
    if any(path.is_symlink() for path in paths + [ROOT / 'internal', ROOT / 'tools']):
        raise ValueError('symlinked helper source directory')
    files = sorted(paths[0].glob('*.go')) + sorted(paths[1].glob('*.c'))
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid helper source input')
    return files


def helper_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in helper_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


class HelperExperiment(BINDING.BindingExperiment):
    def source_hashes(self):
        result = super().source_hashes()
        result.update({str(path.relative_to(ROOT)): VM.digest(path) for path in helper_files() + [Path(__file__)]})
        return result

    def prepare(self, config, report):
        super().prepare(config, report)
        report['kind'] = KIND
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', helper_archive())
        build = '''set -eu
install -d -m 755 /home/arxwall-helper
cd /home/arxwall-binding/src
export PATH=/home/arxwall-binding/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-binding GOCACHE=/home/arxwall-binding/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-helper/helper.test ./internal/pfhelper
chmod 555 /home/arxwall-helper/helper.test
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/launcher tools/native-helper/launcher.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/readonly tools/native-helper/readonly.c
'''
        print('Building native helper component and descriptor enforcement probes.', flush=True)
        VM.required(config, build, timeout=600)
        files = ['/home/arxwall-helper/helper.test', '/home/arxwall-helper/launcher', '/home/arxwall-helper/readonly',
                 '/usr/include/net/pfvar.h', '/usr/include/sys/socket.h', '/bsd']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid native helper input hashes')
        report['helper_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['helper_build_info'] = VM.required(config, '/home/arxwall-binding/go/bin/go version -m /home/arxwall-helper/helper.test').decode().splitlines()

    def probe(self, config, report):
        super().probe(config, report)
        passed = report['binding_tests_passed']
        for name, script in [('readonly-descriptor', '/home/arxwall-helper/readonly'),
                             ('helper-tests', '/home/arxwall-helper/helper.test -test.v -test.timeout=3m')]:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=240)
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            passed = passed and rc == 0
            print(name + ': exit ' + str(rc), flush=True)
        report['helper_tests_passed'] = passed


def interruption_counts(output):
    """Match each kdump -nd entry and return for the single-threaded probe."""
    header, *lines = output.splitlines()
    pid, fd, command, signals, interrupted, pipe_fd = map(int, header.split())
    if min(pid, fd, command, pipe_fd) <= 0 or fd == pipe_fd or len(lines) != 2 * 1026 + 2:
        raise ValueError('incomplete PF syscall evidence')
    prefix = f'{pid} pfintr '
    call, result = (' '.join(line.split()) for line in lines[-2:])
    if not re.fullmatch(prefix + rf'CALL read\({pipe_fd},[1-9][0-9]*,1\)', call) or (
            result != prefix + 'RET read -1 errno 4'):
        raise ValueError('missing interruptible pipe control')
    count = 0
    for i in range(1026):
        call, result = (' '.join(line.split()) for line in lines[2*i:2*i+2])
        if not re.fullmatch(prefix + rf'CALL ioctl\({fd},{command},[1-9][0-9]*\)', call):
            raise ValueError('unexpected PF syscall')
        if result == prefix + 'RET ioctl 0':
            continue
        if i in (0, 1025) or result != prefix + 'RET ioctl -1 errno 4':
            raise ValueError('failed control or unexpected PF return')
        count += 1
    if count != interrupted or signals < count:
        raise ValueError('inconsistent interruption evidence')
    return {'pipe_eintr': True, 'signals': signals, 'eintr': count, 'completed': 1024 - count}


def signal_control_passed(result):
    return (result.get('pipe_eintr') is True and type(result.get('signals')) is int
            and result['signals'] > 0 and result.get('completed') == 1024
            and type(result.get('eintr')) is int and result['eintr'] == 0
            and result.get('exit') == 0 and result.get('stderr_bytes') == 0)


class InterruptionExperiment(HelperExperiment):
    def prepare(self, config, report):
        super().prepare(config, report)
        hashes = VM.required(config, """set -eu
cd /home/arxwall-helper
cc -Wall -Wextra -Werror -O2 -o pfintr /home/arxwall-binding/src/tools/native-helper/pfintr.c
sha256 -q /home/arxwall-helper/pfintr /usr/bin/ktrace /usr/bin/kdump
""").decode().splitlines()
        files = ['/home/arxwall-helper/pfintr', '/usr/bin/ktrace', '/usr/bin/kdump']
        report['helper_native_sha256'].update(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, """set -eu
umask 077
ulimit -c 0
cd /home/arxwall-helper
trap 'rm -f pf.trace pf.dump' EXIT
ktrace -t c -f pf.trace ./pfintr
kdump -nd -t c -f pf.trace >pf.dump
awk '/ioctl/ { started=1 } started && (/ioctl/ || $4 ~ /^read[(]/ || $4 == "read")' pf.dump
""", timeout=60)
        report['interruption'] = {'exit': rc, 'stderr_bytes': len(err)}
        if rc == 0 and not err:
            try:
                report['interruption'].update(interruption_counts(out.decode()))
            except ValueError:
                report['interruption']['invalid_trace'] = True


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--interruption', action='store_true')
    modes.add_argument('--signal-control', action='store_true')
    args = parser.parse_args()
    trace = args.interruption or args.signal_control
    if trace:
        name = 'interruption' if args.interruption else 'signal-control'
        REPORT = ROOT / f'.tools/native-pf-{name}-report.json'
        FAILURE = ROOT / f'.tools/native-pf-{name}-failure.json'
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the helper candidate before qualification')
        experiment = (InterruptionExperiment if trace else HelperExperiment)(BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = (selected == experiment.source_hashes() and
            selected.items() <= report['source_sha256'].items() and all(
                VM.digest(ROOT / path) == digest for path, digest in report['source_sha256'].items()))
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native helper tests failed; private diagnostic receipt retained.')
        if args.signal_control and not signal_control_passed(report['interruption']):
            raise SystemExit('PF signal control failed. Inspect private trace counts.')
        if args.interruption and not report['interruption'].get('eintr'):
            raise SystemExit('PF interruption unverified. Inspect private trace counts.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native helper qualification failed; no raw credentials printed.')
