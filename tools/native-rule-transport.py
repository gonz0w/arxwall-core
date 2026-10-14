#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify one connected local read; never install a listener or service."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('supervision', ROOT / 'tools/native-rule-supervision.py')
SUPERVISION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SUPERVISION)
VM = SUPERVISION.VM
REPORT = ROOT / '.tools/native-rule-transport-report.json'
FAILURE = ROOT / '.tools/native-rule-transport-failure.json'
TESTS = ('TestNativeRuleTransport', 'TestNativeConnectedClientBoundary', 'TestConnectedStreamBoundsAndEOF', 'TestConnectedCancellationDuringReply', 'TestTransportFixtureCannotQualifyReceiverFromFailedOrPartialSend')
ASSERTIONS = (
    'RULE-TRANSPORT-01 exact fragmented request and peer/FD/ancillary/deadline refusals before PF passed',
    'RULE-TRANSPORT-02 native root peer, actual fixed worker and independent counters matched after cleanup',
    'RULE-TRANSPORT-03 fragmented large/precise replies, EOF/budget/frame refusals and no ancillary FD leaks passed',
    'RULE-TRANSPORT-04 root client and non-root bind-time server refused before request bytes',
    'RULE-TRANSPORT-05 complete native admission sends for one/124/125 rights refused before PF passed',
    'RULE-TRANSPORT-06 native 128-right sender E2BIG followed by exact successful admission passed',
    'RULE-TRANSPORT-07 all 17 one-right and 17 64-right native replies fully sent and client descriptors restored passed')


def source_files():
    directory = ROOT / 'native/pfrule'
    files = [directory / name for name in ('admission.c', 'admission.h', 'transport-launcher.c')]
    if any(path.is_symlink() for path in (ROOT / 'native', directory)):
        raise ValueError('symlinked transport directory')
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid transport source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probe = report.get('probes', {}).get('rule-transport', {})
    return (SUPERVISION.qualified(report) and
            SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.named_passes(probe, TESTS) and
            all(assertion in probe.get('stdout', '') for assertion in ASSERTIONS))


class TransportExperiment(SUPERVISION.SupervisionExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path)
                                          for path in source_files() + [Path(__file__)]}

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-binding; install -d -m 700 /home/arxwall-binding/src')
        for archive in (source_archive(), SUPERVISION.source_archive(), SUPERVISION.STARTUP.source_archive(),
                        SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.HELPER.helper_archive()):
            VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', archive)
        VM.required(config, '''set -eu
cd /home/arxwall-binding/src
cc -Wall -Wextra -Werror -fsyntax-only native/pfrule/admission.c tools/native-helper/rule-admission.c
cc -Wall -Wextra -Werror -fsyntax-only native/pfrule/transport-launcher.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -fsyntax-only -DARX_RULE_STARTUP_TEST native/pfrule/transport-launcher.c native/pfrule/launch.c native/pfrule/startup.c
''')
        super().prepare(config, report)
        report['kind'] = 'native-connected-one-shot-rule-transport-not-listener-service-public-api-or-m1-acceptance'
        VM.required(config, '''set -eu
install -d -m 755 /home/arxwall-transport
cd /home/arxwall-binding/src
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-transport/admission tools/native-helper/rule-admission.c native/pfrule/admission.c
cc -Wall -Wextra -Werror -O2 -DARX_RULE_STARTUP_TEST -o /home/arxwall-transport/launcher native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-transport/production-launcher native/pfrule/transport-launcher.c native/pfrule/admission.c native/pfrule/launch.c native/pfrule/startup.c
chmod 555 /home/arxwall-transport/*
''', timeout=120)
        files = ['/home/arxwall-transport/admission', '/home/arxwall-transport/launcher',
                 '/home/arxwall-transport/production-launcher', '/usr/include/sys/socket.h', '/usr/include/sys/un.h']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid transport native hashes')
        report['transport_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, '/home/arxwall-go-worker/worker.test -test.v -test.run="^(TestNativeRuleTransport|TestNativeConnectedClientBoundary|TestConnectedStreamBoundsAndEOF|TestConnectedCancellationDuringReply|TestTransportFixtureCannotQualifyReceiverFromFailedOrPartialSend)$" -rule-transport-fixture=true -test.timeout=180s', timeout=200)
        report['probes']['rule-transport'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Connected caller admission, native counters and client boundary: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the transport candidate before qualification')
        experiment = TransportExperiment(SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native connected transport qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native connected transport qualification failed; no raw credentials printed.')
