#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify explicit PF/cache/API/CLI composition only in the pinned disposable VM."""
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('startup', ROOT / 'tools/native-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)
VM = STARTUP.VM
REPORT = ROOT / '.tools/native-pf-report.json'
FAILURE = ROOT / '.tools/native-pf-failure.json'
CHECKS = ['pf-native-oracle-api-cli-and-cached-reads',
          'pf-helper-outage-retains-honest-stale-generation',
          'pf-helper-restart-recovers-without-core-restart',
          'pf-composition-owned-process-and-listener-shutdown']
PROBES = ['pf-client-native-boundary', 'pf-client-portable-and-protocol-native',
          'pf-public-management-native', 'pf-composition-native']


def source_files():
    files = [ROOT / 'tools/native-helper/launcher.c', ROOT / 'tools/native-pf/probe.go',
             ROOT / 'docs/contracts/pf-v1-examples.json']
    for path in files:
        if path.is_symlink() or not path.is_file() or any(parent.is_symlink() for parent in path.parents):
            raise ValueError('invalid PF composition source input')
    return files


def archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as output:
        for path in source_files():
            output.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def qualified(report):
    probes = report.get('probes', {})
    return (all(probes.get(name, {}).get('passed') is True for name in PROBES) and
            all(report.get(key) is True for key in ('observation_snapshot_unchanged',
                'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')))


class PFExperiment(STARTUP.StartupExperiment):
    def source_hashes(self):
        result = super().source_hashes()
        result.update({str(path.relative_to(ROOT)): VM.digest(path) for path in
                       source_files() + [Path(__file__), ROOT / 'tools/native-startup.py']})
        return result

    def prepare(self, config, report):
        super().prepare(config, report)
        report['kind'] = 'native-pf-cache-api-cli-composition-not-m1-acceptance'
        VM.required(config, 'tar -xf - -C /home/arxwall-startup/src', archive())
        build = '''set -eu
install -d -m 755 /home/arxwall-helper
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-helper/helper.test ./internal/pfhelper
go build -trimpath -buildvcs=false -o /home/arxwall-startup/pf-probe ./tools/native-pf
chmod 555 /home/arxwall-helper/helper.test /home/arxwall-startup/pf-probe
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/launcher tools/native-helper/launcher.c
'''
        print('Building PF client suites, controlled helper launcher and independent composition probe.', flush=True)
        VM.required(config, build, timeout=600)
        files = ['/home/arxwall-helper/helper.test', '/home/arxwall-helper/launcher',
                 '/home/arxwall-startup/pf-probe', '/usr/include/net/pfvar.h', '/usr/include/sys/socket.h']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid PF composition input hashes')
        report['pf_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        scripts = [
            ('pf-client-native-boundary', '/home/arxwall-helper/helper.test -test.v -test.run=^TestNativeClientBoundary$ -test.timeout=3m'),
            ('pf-client-portable-and-protocol-native', "su -m nobody -c '/home/arxwall-helper/helper.test -test.v \"-test.run=^Test(ResponseValidationAndPrecision|FixedExchangePeerDenialAndCancellation|ClientPathAndUnsupportedProfiles)$\" -test.timeout=60s'"),
            ('pf-public-management-native', "cd /home/arxwall-startup/src/internal/management; su -m nobody -c '/home/arxwall-startup/management.test -test.v -test.timeout=90s'"),
            ('pf-composition-native', '/home/arxwall-startup/pf-probe')]
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=360)
            passed = rc == 0
            if name == 'pf-composition-native':
                passed = passed and out.decode().splitlines() == CHECKS
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'passed': passed}
            print(name + ': passed ' + str(passed), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the PF candidate before qualification')
        experiment = PFExperiment(STARTUP.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        if not qualified(json.loads(REPORT.read_text())) or experiment.source_hashes() != selected:
            raise SystemExit('Native PF qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native PF qualification failed; no raw credentials printed.')
