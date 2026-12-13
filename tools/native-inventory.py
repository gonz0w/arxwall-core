#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify unprivileged inventory only in the isolated OpenBSD snapshot."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_bindings', ROOT / 'tools/native-bindings.py')
BINDING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BINDING)
VM = BINDING.VM
REPORT = ROOT / '.tools/native-inventory-report.json'
FAILURE = ROOT / '.tools/native-inventory-failure.json'


def inventory_files():
    directories = ['internal', 'internal/inventory', 'internal/platform', 'internal/platform/openbsd',
                   'tools', 'tools/native-inventory',
                   'tools/native-spike', 'tools/native-spike/testdata', 'tools/native-spike/testdata/openbsd-7.9']
    if any((ROOT / path).is_symlink() for path in directories):
        raise ValueError('symlinked inventory source directory')
    files = [ROOT / 'go.mod', *sorted((ROOT / 'internal/inventory').glob('*.go')),
             *(p for p in sorted((ROOT / 'internal/platform/openbsd').glob('*.go')) if not p.name.endswith('_test.go')),
             ROOT / 'tools/native-inventory/counters.c', ROOT / 'tools/native-inventory/noop.c']
    files += [ROOT / 'tools/native-spike/testdata/openbsd-7.9' / name
              for name in ('os.txt', 'ifconfig-a.txt', 'netstat-inb.txt', 'netstat-rn.txt')]
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError('invalid inventory source input')
    return files


def inventory_archive():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for path in inventory_files():
            archive.add(path, arcname=str(path.relative_to(ROOT)), recursive=False)
    return data.getvalue()


def host_busy():
    # The first iostat row is cumulative since boot. Take only the one-second
    # interval, with disk output disabled. No process names or arguments.
    result = subprocess.run(['/usr/sbin/iostat', '-C', '-n', '0', '-w', '1', '-c', '2'],
                            env=VM.environment(), capture_output=True, check=True, timeout=5)
    lines = result.stdout.splitlines()
    if len(lines) != 4 or lines[1].split() != b'us sy id 1m 5m 15m'.split() or len(lines[-1].split()) != 6:
        raise ValueError('unexpected host CPU columns')
    user, system, idle = map(int, lines[-1].split()[:3])
    if min(user, system, idle) < 0 or max(user, system, idle) > 100 or abs(user + system + idle - 100) > 1:
        raise ValueError('invalid host CPU sample')
    return 100 - idle


def startup_rows(out):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError('duplicate startup field')
        return obj

    markers = [line for line in out.splitlines() if line.startswith(b'ARX_STARTUP ')]
    if len(markers) != 1 or out.splitlines()[-1:] != [b'PASS']:
        raise ValueError('missing successful startup batch')
    rows = json.loads(markers[0].split(b' ', 1)[1], object_pairs_hook=unique)
    if not isinstance(rows, dict) or set(rows) != {'interfaces', 'counters', 'ipv4', 'ipv6', 'services'}:
        raise ValueError('incomplete utility set')
    fields = set('Count StartWallNS TotalWallNS StartUserNS StartSystemNS ParentUserNS ParentSystemNS ChildUserNS ChildSystemNS'.split())
    for pair in rows.values():
        if not isinstance(pair, dict) or set(pair) != {'Utility', 'Control'}:
            raise ValueError('unpaired startup result')
        for row in pair.values():
            if (not isinstance(row, dict) or set(row) != fields or
                    any(type(n) is not int or n < 0 for n in row.values()) or row['Count'] != 20 or
                    not 0 < row['StartWallNS'] <= row['TotalWallNS'] or
                    row['StartUserNS'] > row['ParentUserNS'] or row['StartSystemNS'] > row['ParentSystemNS']):
                raise ValueError('invalid startup counters')
    return rows


def load_admitted(during):
    return len(during) >= 3 and max(during) <= 80 and sum(during) <= 60 * len(during)


def startup_windows(config, report):
    script = ("ulimit -c 0; su -m nobody -c '/home/arxwall-inventory/inventory.test "
              "-test.run=^$ -test.bench=^BenchmarkNativeStartup$ -test.benchtime=20x -test.timeout=2m'")
    windows = report['startup_windows'] = []
    accepted = 0
    remaining = 600  # shared one-second preflight samples across all attempts
    for _ in range(6):
        # Bounded wait for spare capacity. Include SSH, guest calibration and
        # the final overlapping second in the measured host-load envelope.
        samples = []
        while remaining:
            remaining -= 1
            samples.append(host_busy())
            if len(samples) >= 3 and sum(samples[-3:]) <= 150:
                break
        else:
            report['startup_busy_timeout'] = samples
            print('Insufficient spare CPU for three controlled windows.', flush=True)
            return False
        during = []
        with ThreadPoolExecutor(max_workers=1) as pool:
            command = pool.submit(VM.remote, config, script, timeout=150)
            while not command.done():
                during.append(host_busy())
            rc, out, err = command.result()
        if rc or err:
            raise ValueError('native startup benchmark failed')
        rows = startup_rows(out)
        admitted = load_admitted(during)
        windows.append({'pre_busy_pct': samples, 'busy_pct': during, 'accepted': admitted, 'pairs': rows})
        print('Startup window', len(windows), 'accepted:', admitted, flush=True)
        if admitted:
            accepted += 1
            if accepted == 3:
                return True
    return False


class InventoryExperiment:
    def __init__(self, archive):
        self.archive = archive

    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in
                inventory_files() + [Path(__file__), ROOT / 'tools/native-bindings.py']}

    def prepare(self, config, report):
        VM.required(config, 'install -d -m 755 /home/arxwall-inventory /home/arxwall-inventory/src; install -d -m 700 /home/arxwall-inventory/cache')
        VM.required(config, 'cat > /home/arxwall-inventory/go.tar.gz', self.archive.read_bytes(), timeout=180)
        expected = BINDING.GO['artifacts']['openbsd_amd64']['sha256']
        actual = VM.required(config, 'sha256 -q /home/arxwall-inventory/go.tar.gz').decode().strip()
        if actual != expected:
            raise ValueError('guest Go archive integrity failure')
        VM.required(config, 'tar -xzf /home/arxwall-inventory/go.tar.gz -C /home/arxwall-inventory', timeout=180)
        VM.required(config, 'tar -xf - -C /home/arxwall-inventory/src', inventory_archive(), timeout=60)
        report['go_archive_sha256'] = actual
        report['native_go_version'] = VM.required(config, '/home/arxwall-inventory/go/bin/go version').decode().strip()
        if report['native_go_version'] != 'go version ' + BINDING.GO['version'] + ' openbsd/amd64':
            raise ValueError('unexpected guest Go toolchain')
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        report['kind'] = 'native-unprivileged-inventory-component-not-m1-acceptance'
        build = '''set -eu
cd /home/arxwall-inventory/src
export PATH=/home/arxwall-inventory/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-inventory GOCACHE=/home/arxwall-inventory/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-inventory/inventory.test ./internal/inventory
chmod 555 /home/arxwall-inventory/inventory.test
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-inventory/counters tools/native-inventory/counters.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-inventory/noop tools/native-inventory/noop.c
'''
        print('Compiling native inventory tests and independent getifaddrs counter oracle.', flush=True)
        VM.required(config, build, timeout=1800)
        files = ['/home/arxwall-inventory/inventory.test', '/home/arxwall-inventory/counters',
                 '/home/arxwall-inventory/noop', '/bin/ps', '/usr/include/sys/resource.h',
                 '/usr/include/sys/wait.h', '/usr/include/net/if.h', '/usr/include/ifaddrs.h', '/bsd', '/sbin/route']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid native inventory input hashes')
        report['inventory_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['inventory_build_info'] = VM.required(config, '/home/arxwall-inventory/go/bin/go version -m /home/arxwall-inventory/inventory.test').decode().splitlines()
        # Synthetic population only, before the no-change baseline. No live lab
        # gateway, host network, persistent config or extra rtable is touched.
        VM.required(config, '''set -eu
/sbin/ifconfig lo0 inet alias 198.51.100.1 netmask 0xffffff00
/sbin/ifconfig lo0 inet alias 198.51.100.2 netmask 0xffffffff
/sbin/ifconfig lo0 inet6 alias 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff prefixlen 128
''')
        report['fixture_population'] = 'two IPv4 loopback aliases and one long IPv6 loopback alias before baseline'

    def probe(self, config, report):
        passed = True
        scripts = [
            ('inventory-root-refusal', '/home/arxwall-inventory/inventory.test -test.v -test.run=^TestNativeRootCollectionIsRefused$ -test.timeout=30s'),
            ('inventory-unprivileged', "cd /home/arxwall-inventory/src/internal/inventory; su -m nobody -c '/home/arxwall-inventory/inventory.test -test.v -test.timeout=3m'")]
        for name, script in scripts:
            rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=240)
            report['probes'][name] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            passed = passed and rc == 0
            print(name + ': exit ' + str(rc), flush=True)
        if passed and os.environ.get('ARXWALL_INVENTORY_CPU') == '1':
            script = ("ulimit -c 0; su -m nobody -c '/home/arxwall-inventory/inventory.test "
                      "-test.run=^$ -test.bench=^BenchmarkNativeInventoryCPU$ -test.benchtime=30x -test.timeout=3m'")
            rc, out, err = VM.remote(config, script, timeout=240)
            passed = rc == 0 and not err and out.rstrip().endswith(b'PASS') and valid_cpu_batches(out)
            report['probes']['inventory-cpu'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
            print('Inventory CPU batches complete: ' + str(passed), flush=True)
        if passed and os.environ.get('ARXWALL_INVENTORY_STARTUP') == '1':
            passed = startup_windows(config, report)
        report['inventory_tests_passed'] = passed


def valid_cpu_batches(output):
    names = []
    for line in output.splitlines():
        if line.startswith(b'BenchmarkNativeInventoryCPU/'):
            fields = line.split()
            if (fields[1:2] != [b'30'] or
                    not {b'user-us/op', b'system-us/op', b'child-us/op'} <= set(fields)):
                return False
            names.append(fields[0].split(b'/')[1].split(b'-')[0])
    return names == b'collect os interfaces counters ipv4 ipv6 services replay'.split()


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the inventory candidate before qualification')
        VM.run(None, InventoryExperiment(BINDING.fetch_go()), REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        if not (result['inventory_tests_passed'] and not result['working_tree_dirty']
                and all(VM.digest(ROOT / path) == sha for path, sha in result['source_sha256'].items())
                and result['bootstrap_key_rejected'] and result['observation_snapshot_unchanged']
                and result['vm_teardown'] and result['baseline_unchanged']):
            raise SystemExit('Native inventory tests failed; private diagnostic receipt retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native inventory qualification failed; no raw credentials printed.')
