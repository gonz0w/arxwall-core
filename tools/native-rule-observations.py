#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify public rule observations only on the pinned disposable OpenBSD VM."""
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('listener', ROOT / 'tools/native-rule-listener.py')
LISTENER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LISTENER)
SPEC = importlib.util.spec_from_file_location('startup', ROOT / 'tools/native-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)
VM = LISTENER.VM
REPORT = ROOT / '.tools/native-rule-observations-report.json'
FAILURE = ROOT / '.tools/native-rule-observations-failure.json'
CHECKS = (
    'RULE-VIEW-04 actual listener/cache/API/CLI and independent numbered pfctl counters matched',
    'RULE-VIEW-03 exact pinned pages, duplicate labels and authenticated CLI matched',
    'RULE-VIEW-05 outage retained stale facts and independent inventory; explicit recovery resumed reads',
    'RULE-VIEW-02 failed dispatch remained stale; Core preserved interlock and restart refusal',
    'RULE-VIEW-06 Core restart expired old generations, preserved missing facts and stopped owned processes')
NAMESPACE = 'RULE-VIEW-01 fixed profile and namespace refusal boundary passed'
SUITES = {'rule-cache': 'internal/observation', 'rule-management': 'internal/management',
          'rule-commands': 'internal/commands'}


def source_files():
    files = STARTUP.source_files() + sorted((ROOT / 'tools/native-rule-observations').glob('*.go'))
    probe = ROOT / 'tools/native-rule-observations/probe.go'
    if probe not in files:
        raise ValueError('missing rule observation probe')
    for path in files:
        if path.is_symlink() or not path.is_file() or any(
                (ROOT / parent).is_symlink() for parent in path.relative_to(ROOT).parents):
            raise ValueError('invalid rule observation source input')
    return files


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def required_tests(directory):
    names = set()
    for path in (ROOT / directory).glob('*_test.go'):
        names.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.MULTILINE))
    return sorted(names - {'TestRootStartupRefused', 'TestRootServerRefusal'})


def qualified(report):
    probes = report.get('probes', {})
    namespace = probes.get('rule-client-namespace', {})
    return (LISTENER.qualified(report) and namespace.get('exit') == 0 and
            LISTENER.TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.named_passes(
                namespace, ['TestNativeFixedRuleNamespace']) and NAMESPACE in namespace.get('stdout', '') and
            all(LISTENER.TRANSPORT.SUPERVISION.STARTUP.GO_WORKER.WORKER.RULES.named_passes(
                probes.get(name, {}), required_tests(directory)) for name, directory in SUITES.items()) and
            probes.get('rule-composition', {}).get('exit') == 0 and
            probes['rule-composition'].get('stdout', '').splitlines() == list(CHECKS))


class RuleObservationsExperiment(LISTENER.ListenerExperiment):
    def source_hashes(self):
        return super().source_hashes() | {str(path.relative_to(ROOT)): VM.digest(path) for path in
            source_files() + [Path(__file__), ROOT / 'tools/native-startup.py']}

    def prepare(self, config, report):
        super().prepare(config, report)
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive())
        VM.required(config, 'find /home/arxwall-binding/src -type d -exec chmod 755 {} +; find /home/arxwall-binding/src -type f -exec chmod 644 {} +')
        report['kind'] = 'native-fixed-rule-listener-cache-api-cli-composition-not-installed-service-or-full-m1-acceptance'
        print('Building native production/fixed-fixture Core, CLI, public probe and behavioral suites.', flush=True)
        VM.required(config, '''set -eu
install -d -m 755 /home/arxwall-rule-observations
cd /home/arxwall-binding/src
export PATH=/home/arxwall-binding/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-binding GOCACHE=/home/arxwall-binding/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go build -trimpath -buildvcs=false -o /home/arxwall-rule-observations/production-core ./cmd/arxwall-core
go build -tags arxrulefixture -trimpath -buildvcs=false -o /home/arxwall-rule-observations/arxwall-core ./cmd/arxwall-core
go build -trimpath -buildvcs=false -o /home/arxwall-rule-observations/arxwallctl ./cmd/arxwallctl
go build -trimpath -buildvcs=false -o /home/arxwall-rule-observations/probe ./tools/native-rule-observations
go test -c -trimpath -buildvcs=false -o /home/arxwall-rule-observations/cache.test ./internal/observation
go test -c -trimpath -buildvcs=false -o /home/arxwall-rule-observations/management.test ./internal/management
go test -c -trimpath -buildvcs=false -o /home/arxwall-rule-observations/commands.test ./internal/commands
chmod 555 /home/arxwall-rule-observations/*
''', timeout=900)
        files = ['/home/arxwall-rule-observations/' + name for name in
                 ('production-core', 'arxwall-core', 'arxwallctl', 'probe', 'cache.test', 'management.test', 'commands.test')]
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid rule observation build hashes')
        report['rule_observations_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['rule_core_build_info'] = VM.required(config, '/home/arxwall-binding/go/bin/go version -m /home/arxwall-rule-observations/arxwall-core').decode().splitlines()

    def probe(self, config, report):
        super().probe(config, report)
        scripts = [('rule-client-namespace', '/home/arxwall-go-worker/worker.test -test.v -test.run=^TestNativeFixedRuleNamespace$ -rule-listener-fixture=true -test.timeout=60s')]
        for name, directory in SUITES.items():
            binary = {'rule-cache': 'cache', 'rule-management': 'management', 'rule-commands': 'commands'}[name]
            scripts.append((name, f"cd /home/arxwall-binding/src/{directory}; su -m nobody -c '/home/arxwall-rule-observations/{binary}.test -test.v -test.timeout=90s'"))
        scripts.append(('rule-composition', '/home/arxwall-rule-observations/probe'))
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=360)
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            print(name + ': exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the rule observations candidate before qualification')
        experiment = RuleObservationsExperiment(STARTUP.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = (experiment.source_hashes() == selected and all(
            VM.digest(ROOT / path) == sha for path, sha in report['source_sha256'].items()))
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native rule observations qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native rule observations qualification failed; no raw credentials printed.')
