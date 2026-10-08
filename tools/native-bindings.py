#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compile and qualify the libc binding only in the isolated OpenBSD snapshot."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
GO = json.loads((ROOT / 'tools/go-artifacts.json').read_text())
PACKAGE = Path('internal/platform/openbsd')
REPORT = ROOT / '.tools/native-bindings-report.json'
FAILURE = ROOT / '.tools/native-bindings-failure.json'


def fetch_go():
    cache = ROOT / '.tools/native-toolchains'
    if cache.is_symlink():
        raise ValueError('symlinked native toolchain cache')
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = cache / (GO['version'] + '.openbsd-amd64.tar.gz')
    if target.is_symlink():
        raise ValueError('symlinked native toolchain archive')
    pin = GO['artifacts']['openbsd_amd64']
    if not target.exists():
        partial = target.with_suffix('.part')
        if partial.is_symlink():
            raise ValueError('symlinked partial archive')
        with urllib.request.urlopen(pin['url'], timeout=60) as source, partial.open('wb') as output:
            while block := source.read(1 << 20):
                output.write(block)
        VM.verify(partial, pin['sha256'])
        partial.replace(target)
    VM.verify(target, pin['sha256'])
    return target


def source_files():
    for path in (ROOT / 'internal', ROOT / 'internal/platform', ROOT / PACKAGE):
        if path.is_symlink():
            raise ValueError('symlinked native source directory')
    return [ROOT / 'go.mod', *sorted((ROOT / PACKAGE).glob('*.go'))]


def source_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in source_files():
            if path.is_symlink() or not path.is_file():
                raise ValueError('invalid native source input')
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


class BindingExperiment:
    def __init__(self, archive):
        self.archive = archive

    def source_hashes(self):
        paths = source_files() + [Path(__file__)]
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in paths}

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-binding; install -d -m 700 /home/arxwall-binding/src /home/arxwall-binding/cache')
        VM.required(config, 'cat > /home/arxwall-binding/go.tar.gz', self.archive.read_bytes(), timeout=180)
        expected = GO['artifacts']['openbsd_amd64']['sha256']
        actual = VM.required(config, 'sha256 -q /home/arxwall-binding/go.tar.gz').decode().strip()
        if actual != expected:
            raise ValueError('guest Go archive integrity failure')
        VM.required(config, 'tar -xzf /home/arxwall-binding/go.tar.gz -C /home/arxwall-binding', timeout=180)
        VM.required(config, 'tar -xf - -C /home/arxwall-binding/src', source_archive(), timeout=60)
        report['go_archive_sha256'] = actual
        report['native_go_version'] = VM.required(config, '/home/arxwall-binding/go/bin/go version').decode().strip()
        if report['native_go_version'] != 'go version ' + GO['version'] + ' openbsd/amd64':
            raise ValueError('unexpected guest Go toolchain')
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        report['kind'] = 'native-libc-binding-component-not-m1-acceptance'
        # No module downloads, host mounts, build VCS inference or external linker input.
        build = '''set -eu
cd /home/arxwall-binding/src
export PATH=/home/arxwall-binding/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-binding GOCACHE=/home/arxwall-binding/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-binding/binding.test ./internal/platform/openbsd
chmod 555 /home/arxwall-binding/binding.test
'''
        print('Compiling native Go/CGo test executable (cold TCG toolchain cache).', flush=True)
        VM.required(config, build, timeout=1800)
        report['binding_binary_sha256'] = VM.required(config, 'sha256 -q /home/arxwall-binding/binding.test').decode().strip()
        report['binding_build_info'] = VM.required(config, '/home/arxwall-binding/go/bin/go version -m /home/arxwall-binding/binding.test').decode().splitlines()

    def probe(self, config, report):
        rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-binding/binding.test -test.v -test.timeout=5m', timeout=360)
        report['probes']['binding-tests'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Native binding test suite: exit ' + str(rc), flush=True)
        # Preserve a bounded diagnostic receipt on test failure; never promote it to success.
        report['binding_tests_passed'] = rc == 0


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the native candidate before qualification')
        VM.run(None, BindingExperiment(fetch_go()), REPORT, FAILURE)
        if not json.loads(REPORT.read_text())['binding_tests_passed']:
            raise SystemExit('Native binding tests failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native binding qualification failed; no raw credentials printed.')
