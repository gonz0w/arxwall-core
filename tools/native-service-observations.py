#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify service runtime only in a disposable pinned OpenBSD guest."""
import importlib.util
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import struct
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_startup', ROOT / 'tools/native-startup.py')
STARTUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STARTUP)
VM = STARTUP.VM
REPORT = ROOT / '.tools/native-service-observations-report.json'
FAILURE = ROOT / '.tools/native-service-observations-failure.json'


def ps_without_external_dependencies(data):
    """Bounded audit of this profile's system ps, not a product ELF loader."""
    if not 64 <= len(data) <= 8 << 20 or data[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<H', data, 18)[0] != 62:
        return False
    offset = struct.unpack_from('<Q', data, 32)[0]
    size, count = struct.unpack_from('<HH', data, 54)
    if size != 56 or not 0 < count <= 128 or offset < 64 or offset + size * count > len(data):
        return False
    loaded = False
    for index in range(count):
        header = struct.unpack_from('<IIQQQQQQ', data, offset + index * size)
        loaded = loaded or header[0] == 1
        if header[0] == 3:  # PT_INTERP
            return False
        if header[0] == 2:  # PT_DYNAMIC may exist in a static PIE.
            start, length = header[2], header[5]
            if length == 0 or length % 16 or start + length > len(data):
                return False
            terminated = False
            for position in range(start, start + length, 16):
                tag = struct.unpack_from('<qQ', data, position)[0]
                if tag == 0:
                    terminated = True
                    break
                if tag == 1:  # DT_NEEDED
                    return False
            if not terminated:
                return False
    return loaded


def source_files():
    paths = STARTUP.source_files() + [ROOT / 'tools/native-service-observations/fixture.c',
                                    Path(__file__), ROOT / 'tools/native-startup.py',
                                    ROOT / 'tools/native-bindings.py']
    paths += [ROOT / 'tools/native-spike/testdata/openbsd-7.9' / name
              for name in ('os.txt', 'ifconfig-a.txt', 'netstat-inb.txt', 'netstat-rn.txt')]
    for path in paths:
        if any(parent.is_symlink() for parent in path.parents if parent == ROOT or parent.is_relative_to(ROOT)):
            raise ValueError('symlinked service source directory')
        if path.is_symlink() or not path.is_file():
            raise ValueError('invalid service source input')
    return paths


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def suite_tests(directory, excluded=()):
    required = set()
    for path in sorted((ROOT / directory).glob('*_test.go')):
        if path.name in excluded:
            continue
        required.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.MULTILINE))
    return required


def suite_passed(rc, out, required):
    actual = set(re.findall(r'^--- PASS: (\w+) \(', out.decode(), re.MULTILINE))
    return rc == 0 and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')


class ServiceObservationExperiment(STARTUP.StartupExperiment):
    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in source_files()}

    def archive_source(self):
        return source_archive()

    def prepare(self, config, report):
        super().prepare(config, report)
        build = '''set -eu
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-startup/inventory.test ./internal/inventory
go test -c -trimpath -buildvcs=false -o /home/arxwall-startup/observation.test ./internal/observation
install -d -m 755 /home/arxwall-service-observations
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-service-observations/fixture tools/native-service-observations/fixture.c
cp /home/arxwall-service-observations/fixture /home/arxwall-service-observations/relayd
chmod 555 /home/arxwall-startup/inventory.test /home/arxwall-startup/observation.test /home/arxwall-service-observations/fixture /home/arxwall-service-observations/relayd
'''
        VM.required(config, build, timeout=600)
        report['kind'] = 'native-service-observation-runtime-component-not-m1-acceptance'
        files = ['/bin/ps', '/usr/include/sys/sysctl.h', '/usr/include/sys/proc.h',
                 '/home/arxwall-service-observations/fixture', '/home/arxwall-startup/inventory.test',
                 '/home/arxwall-startup/observation.test']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files) or any(not re.fullmatch(r'[0-9a-f]{64}', value) for value in hashes):
            raise ValueError('invalid native service provenance')
        report['services_native_sha256'] = dict(zip(files, hashes, strict=True))
        binary = VM.required(config, '/bin/cat /bin/ps', timeout=30)
        if not ps_without_external_dependencies(binary) or hashlib.sha256(binary).hexdigest() != report['services_native_sha256']['/bin/ps']:
            raise ValueError('unreviewed ps executable dependencies or fingerprint')
        report['ps_dependency_audit'] = {'passed': True, 'elf_class': 64, 'machine': 'amd64',
                                         'pt_interp_present': False, 'dt_needed_present': False}
        VM.SNAPSHOTS = dict(VM.SNAPSHOTS, services='/bin/ps -A -o ucomm= | /usr/bin/sort -u')
        report['service_baseline'] = 'accounting-name set; no rc script evaluation or health assertion'

    def composition_script(self):
        return '/home/arxwall-service-observations/fixture'

    def probe(self, config, report):
        super().probe(config, report)
        inventory_tests = suite_tests('internal/inventory', ('native_openbsd_test.go', 'services_native_openbsd_test.go', 'wait_unavailable_test.go'))
        scripts = [
            ('services-root-refusal', '/home/arxwall-startup/inventory.test -test.v -test.run=^TestNativeRootCollectionIsRefused$ -test.timeout=30s', {'TestNativeRootCollectionIsRefused'}),
            ('services-native-collector-fixture', '/home/arxwall-service-observations/fixture inventory', {'TestNativeServiceFixture'}),
            ('services-parser-runner', "cd /home/arxwall-startup/src/internal/inventory; su -m nobody -c '/home/arxwall-startup/inventory.test -test.v -test.run=\"^(" + '|'.join(sorted(inventory_tests)) + ")$\" -test.timeout=90s'", inventory_tests),
            ('services-cache-ownership-scheduler', "cd /home/arxwall-startup/src/internal/observation; su -m nobody -c '/home/arxwall-startup/observation.test -test.v -test.timeout=90s'", suite_tests('internal/observation')),
        ]
        passed = True
        for name, script, required in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=150)
            ok = suite_passed(rc, out, required)
            report['probes'][name] = {'exit': rc, 'passed': ok, 'required_tests': sorted(required)}
            # Private failure diagnostics are never promoted to public evidence.
            if not ok:
                report['probes'][name]['private_stdout'] = out.decode(errors='replace')
                report['probes'][name]['private_stderr'] = err.decode(errors='replace')
            passed = passed and ok
            print(name + ': ' + ('passed' if ok else 'failed'), flush=True)
        report['service_runtime_tests_passed'] = passed


def qualified(report):
    return (STARTUP.qualified(report) and report.get('service_runtime_tests_passed') is True
            and report.get('ps_dependency_audit', {}).get('passed') is True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the service runtime candidate before qualification')
        VM.run(None, ServiceObservationExperiment(STARTUP.BINDING.fetch_go()), REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        passed = qualified(result)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not passed:
            raise SystemExit('Native service runtime qualification failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native service runtime qualification failed; no raw credentials or inventories printed.')
