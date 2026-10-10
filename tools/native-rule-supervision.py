#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify fixed foreground Go supervision, never a service or public transport."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('startup', ROOT / 'tools/native-worker-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)
VM = STARTUP.VM
REPORT = ROOT / '.tools/native-rule-supervision-report.json'
FAILURE = ROOT / '.tools/native-rule-supervision-failure.json'
TESTS = ('TestNativeRuleSupervision', 'TestSupervisionClosesSealsAndValidatesBeforeFacts')
ASSERTIONS = (
    'RULE-SUPERVISION-01 static fixed launcher and exact native counters matched',
    'RULE-SUPERVISION-02 EOF and retained-output stalls killed and reaped without facts',
    'RULE-SUPERVISION-03 overflow, failed exit and malformed frame refused without facts',
    'RULE-SUPERVISION-04 closed-output descendant and capped fork group resolved before facts',
    'RULE-SUPERVISION-05 independent UID cleanup, ownership release and controlled restart passed')


def source_files():
    directories = [ROOT / 'cmd/arxwall-rule-worker', ROOT / 'tools/native-supervised-fixture']
    files = [ROOT / ('native/pfrule/' + name) for name in ('launcher.c', 'launch.c', 'launch.h')]
    for directory in directories:
        if directory.is_symlink() or directory.parent.is_symlink():
            raise ValueError('symlinked supervision source directory')
        sources = sorted(directory.glob('*.go'))
        if not sources:
            raise ValueError('missing supervision entry')
        files.extend(sources)
    if any(path.is_symlink() or path.parent.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid supervision source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probe = report.get('probes', {}).get('rule-supervision', {})
    return (STARTUP.qualified(report) and report.get('supervised_static_amd64_elf') is True and
            STARTUP.GO_WORKER.WORKER.RULES.named_passes(probe, TESTS) and
            all(assertion in probe.get('stdout', '') for assertion in ASSERTIONS))


class SupervisionExperiment(STARTUP.StartupExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path)
                                          for path in source_files() + [Path(__file__)]}

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-binding; install -d -m 700 /home/arxwall-binding/src')
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive())
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', STARTUP.source_archive())
        VM.required(config, 'set -eu; cd /home/arxwall-binding/src; cc -Wall -Wextra -Werror -fsyntax-only native/pfrule/launcher.c native/pfrule/launch.c native/pfrule/startup.c; cc -Wall -Wextra -Werror -fsyntax-only -DARX_RULE_STARTUP_TEST native/pfrule/launcher.c native/pfrule/launch.c native/pfrule/startup.c')
        super().prepare(config, report)
        report['kind'] = 'native-fixed-one-shot-rule-supervision-not-service-transport-or-m1-acceptance'
        script = '''set -eu
install -d -m 755 /home/arxwall-supervision
cd /home/arxwall-binding/src
export PATH=/home/arxwall-binding/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-binding GOCACHE=/home/arxwall-binding/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go build -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o /home/arxwall-supervision/worker.original ./cmd/arxwall-rule-worker
for mode in 1 2 3 4 5 6 7; do
 go build -trimpath -buildvcs=false -ldflags="-X main.fixtureMode=$mode -linkmode external -extldflags '-static'" -o /home/arxwall-supervision/fixture-$mode ./tools/native-supervised-fixture
done
cc -Wall -Wextra -Werror -O2 -DARX_RULE_STARTUP_TEST -o /home/arxwall-supervision/launcher native/pfrule/launcher.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-supervision/production-launcher native/pfrule/launcher.c native/pfrule/launch.c native/pfrule/startup.c
cc -Wall -Wextra -Werror -O2 -pthread -o /home/arxwall-supervision/signal-profile tools/native-helper/supervision-signals.c
chmod 555 /home/arxwall-supervision/*
'''
        print('Building fixed foreground supervisor and seven compile-time failure images.', flush=True)
        VM.required(config, script, timeout=300)
        binary = VM.required(config, 'cat /home/arxwall-supervision/worker.original', timeout=60)
        report['supervised_static_amd64_elf'] = STARTUP.GO_WORKER.static_amd64_elf(binary)
        if not report['supervised_static_amd64_elf']:
            raise ValueError('supervised entry has an interpreter or dynamic segment')
        files = ['/home/arxwall-supervision/worker.original', '/home/arxwall-supervision/launcher',
                 '/home/arxwall-supervision/signal-profile',
                 '/home/arxwall-supervision/production-launcher', '/usr/include/sys/wait.h',
                 '/usr/include/pthread.h', '/usr/include/signal.h']
        files += ['/home/arxwall-supervision/fixture-' + str(mode) for mode in range(1, 8)]
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid supervision native hashes')
        report['supervision_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, '/home/arxwall-go-worker/worker.test -test.v -test.run="^(TestNativeRuleSupervision|TestSupervisionClosesSealsAndValidatesBeforeFacts)$" -rule-supervision-fixture=true -test.timeout=90s', timeout=110)
        report['probes']['rule-supervision'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Fixed Go supervisor, refusal, cleanup and independent counters: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the supervision candidate before qualification')
        experiment = SupervisionExperiment(STARTUP.GO_WORKER.WORKER.RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native supervision qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native supervision qualification failed; no raw credentials printed.')
