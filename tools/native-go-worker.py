#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify the fixed jailed Go/CGo rule collector on disposable OpenBSD."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('worker', ROOT / 'tools/native-worker.py')
WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKER)
VM = WORKER.VM
REPORT = ROOT / '.tools/native-go-worker-report.json'
FAILURE = ROOT / '.tools/native-go-worker-failure.json'
TESTS = ('TestFramePrecisionScopeAndCanonicalRefusals', 'TestFrameWorstCaseAndBudgets',
         'TestCollectionClosesBeforePledgeAndNeverEmitsOnFailure', 'TestNativeJailedGoWorker', 'FuzzWorkerFrame')
ASSERTIONS = ('GO-WORKER-01 static Go/CGo jail and independent exact counters matched',
              'GO-WORKER-02 invalid inherited capabilities refused without facts',
              'GO-WORKER-03 EOF stall and same-group descendant cleanup passed',
              'GO-WORKER-04 hard process cap, overflow, exit/frame refusal and recovery passed')


def static_amd64_elf(data):
    if len(data) < 64 or data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 62:
        return False
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    if size != 56 or not 1 <= count <= 128 or offset < 64 or offset + size * count > len(data):
        return False
    kinds = [struct.unpack_from('<I', data, offset + size * i)[0] for i in range(count)]
    return 1 in kinds and 2 not in kinds and 3 not in kinds


def source_files():
    directories = [ROOT / 'internal/pfruleworker', ROOT / 'tools/native-go-worker']
    files = []
    for directory in directories:
        if directory.is_symlink() or directory.parent.is_symlink():
            raise ValueError('symlinked worker source directory')
        files.extend(sorted(directory.glob('*.go')))
    if not files or any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid worker source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probe = report.get('probes', {}).get('jailed-go-worker', {})
    return (WORKER.qualified(report) and report.get('static_amd64_elf') is True and
            WORKER.RULES.named_passes(probe, TESTS) and
            all(assertion in probe.get('stdout', '') for assertion in ASSERTIONS))


class GoWorkerExperiment(WORKER.WorkerExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path) for path in
                                          source_files() + [Path(__file__)]}

    def prepare(self, config, report):
        super().prepare(config, report)
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive())
        report['kind'] = 'native-jailed-go-cgo-rule-worker-component-not-production-broker-or-m1-acceptance'
        build = '''set -eu
install -d -m 755 /home/arxwall-go-worker /home/arxwall-go-worker/jail
cd /home/arxwall-binding/src
export PATH=/home/arxwall-binding/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-binding GOCACHE=/home/arxwall-binding/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go build -trimpath -buildvcs=false -ldflags='-linkmode external -extldflags "-static"' -o /home/arxwall-go-worker/jail/worker ./tools/native-go-worker
go test -c -trimpath -buildvcs=false -o /home/arxwall-go-worker/worker.test ./internal/pfruleworker
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-go-worker/jail/fixture tools/native-helper/go-worker-failure.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-go-worker/supervisor tools/native-helper/go-worker-supervisor.c
chmod 555 /home/arxwall-go-worker/jail/worker /home/arxwall-go-worker/jail/fixture /home/arxwall-go-worker/worker.test /home/arxwall-go-worker/supervisor
'''
        print('Building static native Go/CGo worker and fixed jail supervision fixtures.', flush=True)
        VM.required(config, build, timeout=600)
        binary = VM.required(config, 'cat /home/arxwall-go-worker/jail/worker', timeout=60)
        report['static_amd64_elf'] = static_amd64_elf(binary)
        if not report['static_amd64_elf']:
            raise ValueError('worker has an interpreter or dynamic segment')
        files = ['/home/arxwall-go-worker/jail/worker', '/home/arxwall-go-worker/jail/fixture',
                 '/home/arxwall-go-worker/worker.test', '/home/arxwall-go-worker/supervisor', '/usr/include/sys/resource.h']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid native Go worker hashes')
        report['go_worker_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['go_worker_build_info'] = VM.required(config, '/home/arxwall-binding/go/bin/go version -m /home/arxwall-go-worker/jail/worker').decode().splitlines()

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-go-worker/worker.test -test.v -jailed-worker-fixture=true -test.timeout=90s', timeout=110)
        report['probes']['jailed-go-worker'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Jailed Go/CGo worker, independent counters and lifecycle: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the Go worker candidate before qualification')
        experiment = GoWorkerExperiment(WORKER.RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native Go worker qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native Go worker qualification failed; no raw credentials printed.')
