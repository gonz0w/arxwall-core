#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify fixed foreground serialized rule dispatch; never install a service."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import struct
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('transport', ROOT / 'tools/native-rule-transport.py')
TRANSPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRANSPORT)
VM = TRANSPORT.VM
REPORT = ROOT / '.tools/native-rule-listener-report.json'
FAILURE = ROOT / '.tools/native-rule-listener-failure.json'
TESTS = ('TestNativeRuleListenerNamespace', 'TestNativeRuleListenerReads', 'TestNativeRuleListenerInterlock')
ASSERTIONS = (
    'RULE-LISTENER-01 unsafe namespace/state/static image and stale socket refused without replacement',
    'RULE-LISTENER-02 exclusive listener ownership and graceful idle stop passed',
    'RULE-LISTENER-03 pledged parent retained no PF/outside handles and wrong peers never dispatched',
    'RULE-LISTENER-04 overlapping actual reads serialized, independent counters matched and cleanup completed',
    'RULE-LISTENER-05 failed/stalled dispatches and parent timeout retained interlock and refused restart',
    'RULE-LISTENER-06 active graceful stop and fresh static exec profile passed',
    'RULE-LISTENER-07 parent death retained interlock with live child; explicit fixture reconciliation preceded restart')


def static_pie_amd64_elf(data):
    """Bounded static C PIE profile; the prior Go ET_EXEC validator is unchanged."""
    if not 64 <= len(data) <= 64 * 1024 * 1024 or data[:7] != b'\x7fELF\x02\x01\x01':
        return False
    kind, machine, version, entry, offset = struct.unpack_from('<HHIQQ', data, 16)
    header, size, count = struct.unpack_from('<HHH', data, 52)
    if (kind, machine, version, header, size) != (3, 62, 1, 64, 56) or not 1 <= count <= 128:
        return False
    if offset < 64 or offset + size * count > len(data):
        return False
    executable = False
    dynamic = 0
    for index in range(count):
        kind, flags, start, address, _, files, memory, _ = struct.unpack_from('<IIQQQQQQ', data, offset + size * index)
        if kind == 3 or start > len(data) or files > len(data) - start:
            return False
        if kind == 1:
            if files > memory or address + memory > (1 << 64) - 1:
                return False
            executable |= bool(flags & 1 and address <= entry < address + memory)
        if kind == 2:
            dynamic += 1
            if dynamic != 1 or not files or files % 16 or files > 512 * 16 or files > memory:
                return False
            terminated = False
            for item in range(start, start + files, 16):
                tag = struct.unpack_from('<q', data, item)[0]
                if tag == 0:
                    terminated = True
                    break
                if tag in (1, 22, 0x7ffffffd, 0x7fffffff):
                    return False
            if not terminated:
                return False
    return executable and dynamic == 1


def source_files():
    directory = ROOT / 'native/pfrule'
    files = [directory / 'listener.c']
    if any(path.is_symlink() for path in (ROOT / 'native', directory)):
        raise ValueError('symlinked listener directory')
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid listener source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probe = report.get('probes', {}).get('rule-listener', {})
    return (TRANSPORT.qualified(report) and report.get('listener_static_amd64_elf') is True and
            TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.named_passes(probe, TESTS) and
            all(assertion in probe.get('stdout', '') for assertion in ASSERTIONS))


class ListenerExperiment(TRANSPORT.TransportExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path)
                                          for path in source_files() + [Path(__file__)]}

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-binding; install -d -m 700 /home/arxwall-binding/src')
        for archive in (source_archive(), TRANSPORT.SUPERVISION.STARTUP.source_archive(),
                        TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.HELPER.helper_archive()):
            VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', archive)
        VM.required(config, '''set -eu
cd /home/arxwall-binding/src
cc -Wall -Wextra -Werror -fsyntax-only native/pfrule/listener.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -fsyntax-only -DARX_RULE_LISTENER_TEST native/pfrule/listener.c native/pfrule/startup.c
for mode in 1 2 3; do
 cc -Wall -Wextra -Werror -fsyntax-only -DFIXTURE_MODE=$mode tools/native-helper/listener-child.c
done
cc -Wall -Wextra -Werror -O2 -static -DARX_RULE_LISTENER_TEST -o /home/arxwall-binding/listener-preflight native/pfrule/listener.c native/pfrule/startup.c
''')
        if not static_pie_amd64_elf(VM.required(config, 'cat /home/arxwall-binding/listener-preflight', timeout=60)):
            raise ValueError('base-C static PIE profile failed before cold Go build')
        super().prepare(config, report)
        report['kind'] = 'native-fixed-foreground-rule-listener-dispatch-interlock-not-installed-service-or-public-m1-acceptance'
        VM.required(config, '''set -eu
install -d -m 755 /home/arxwall-listener-fixtures /home/arxwall-listener-bin
install -d -m 710 /home/arxwall-listener-socket
chown 0:65534 /home/arxwall-listener-socket
install -d -m 700 /home/arxwall-listener-state
: > /home/arxwall-listener-state/dispatch.state
chmod 600 /home/arxwall-listener-state/dispatch.state
cd /home/arxwall-binding/src
cc -Wall -Wextra -Werror -O2 -static -DARX_RULE_LISTENER_TEST -o /home/arxwall-listener-fixtures/listener native/pfrule/listener.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-listener-fixtures/production-listener native/pfrule/listener.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -DARX_RULE_STARTUP_TEST -o /home/arxwall-listener-fixtures/read.original native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-listener-fixtures/production-read native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
for mode in 1 2 3; do
 cc -Wall -Wextra -Werror -O2 -static -DFIXTURE_MODE=$mode -o /home/arxwall-listener-fixtures/child-$mode tools/native-helper/listener-child.c
done
chmod 555 /home/arxwall-listener-fixtures/*
install -m 555 /home/arxwall-listener-fixtures/read.original /home/arxwall-listener-bin/arxwall-rule-read
printf 'public fixture\n' > /home/arxwall-listener-fixtures/sentinel
''', timeout=120)
        programs = ['/home/arxwall-listener-fixtures/' + name for name in
                    ('listener', 'production-listener', 'read.original', 'production-read', 'child-1', 'child-2', 'child-3')]
        report['listener_static_amd64_elf'] = all(static_pie_amd64_elf(
            VM.required(config, 'cat ' + program, timeout=60)) for program in programs)
        if not report['listener_static_amd64_elf']:
            raise ValueError('listener/entry fixture is not bounded static PIE without library dependencies')
        files = programs + ['/usr/include/sys/socket.h', '/usr/include/sys/wait.h', '/usr/include/unistd.h',
                            '/usr/include/fcntl.h', '/usr/bin/fstat']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid listener native hashes')
        report['listener_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, '/home/arxwall-go-worker/worker.test -test.v -test.run="^(TestNativeRuleListenerNamespace|TestNativeRuleListenerReads|TestNativeRuleListenerInterlock)$" -rule-listener-fixture=true -test.timeout=180s', timeout=200)
        report['probes']['rule-listener'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Fixed listener namespace, serial reads and persistent interlock: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the listener candidate before qualification')
        experiment = ListenerExperiment(TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native listener qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native listener qualification failed; no raw credentials printed.')
