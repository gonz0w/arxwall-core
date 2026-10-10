#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify pre-runtime jail validation and ownership on disposable OpenBSD."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('go_worker', ROOT / 'tools/native-go-worker.py')
GO_WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GO_WORKER)
VM = GO_WORKER.VM
REPORT = ROOT / '.tools/native-worker-startup-report.json'
FAILURE = ROOT / '.tools/native-worker-startup-failure.json'
ASSERTIONS = ('RULE-STARTUP-01 unsafe ownership, permissions, symlinks, links, missing files and extras refused',
              'RULE-STARTUP-02 static ELF bounds, architecture, interpreter and dynamic refusals passed',
              'RULE-STARTUP-03 exclusive process ownership, release and descriptor cleanup passed',
              'RULE-STARTUP-04 held jail entry and actual Go/CGo counters matched independent bounds')


def source_files():
    directory = ROOT / 'native/pfrule'
    if any(path.is_symlink() for path in (ROOT / 'native', directory)):
        raise ValueError('symlinked startup source directory')
    files = [directory / 'startup.c', directory / 'startup.h']
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid startup source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probe = report.get('probes', {}).get('worker-startup', {})
    return (GO_WORKER.qualified(report) and
            GO_WORKER.WORKER.RULES.named_passes(probe, ('TestNativeValidatedStartup',)) and
            all(assertion in probe.get('stdout', '') for assertion in ASSERTIONS))


class StartupExperiment(GO_WORKER.GoWorkerExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path) for path in
                                          source_files() + [Path(__file__)]}

    def prepare(self, config, report):
        # Fail C warnings early, before the cold native Go/CGo builds. These
        # archives are the same validated, public inputs used by parent stages.
        VM.required(config, 'install -d -m 755 /home/arxwall-binding; install -d -m 700 /home/arxwall-binding/src')
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive())
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', GO_WORKER.WORKER.RULES.HELPER.helper_archive())
        VM.required(config, 'set -eu; cd /home/arxwall-binding/src; cc -Wall -Wextra -Werror -fsyntax-only -DARX_RULE_STARTUP_TEST tools/native-helper/startup-validation.c native/pfrule/startup.c; cc -Wall -Wextra -Werror -fsyntax-only native/pfrule/startup.c')
        super().prepare(config, report)
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive())
        report['kind'] = 'native-rule-worker-startup-component-not-service-or-m1-acceptance'
        script = '''set -eu
install -d -m 755 /home/arxwall-startup /home/arxwall-startup/jail
install -d -m 700 /home/arxwall-startup/owner
install -m 555 /home/arxwall-go-worker/jail/worker /home/arxwall-startup/jail/worker
: > /home/arxwall-startup/owner/owner.lock
chmod 600 /home/arxwall-startup/owner/owner.lock
cd /home/arxwall-binding/src
cc -Wall -Wextra -Werror -O2 -DARX_RULE_STARTUP_TEST -o /home/arxwall-startup/validation tools/native-helper/startup-validation.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -c -o /home/arxwall-startup/production-startup.o native/pfrule/startup.c
chmod 555 /home/arxwall-startup/validation
'''
        VM.required(config, script, timeout=120)
        files = ['/home/arxwall-startup/validation', '/home/arxwall-startup/production-startup.o',
                 '/home/arxwall-startup/jail/worker', '/usr/include/elf.h', '/usr/include/sys/stat.h']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid startup input hashes')
        report['worker_startup_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, '/home/arxwall-go-worker/worker.test -test.v -test.run=^TestNativeValidatedStartup$ -validated-startup-fixture=true -test.timeout=50s', timeout=70)
        report['probes']['worker-startup'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Worker startup validation and exclusive ownership: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the startup candidate before qualification')
        experiment = StartupExperiment(GO_WORKER.WORKER.RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native startup qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native startup qualification failed; no raw credentials printed.')
