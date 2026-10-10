#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Research-only base-process primitive in the isolated OpenBSD snapshot."""
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
REPORT = ROOT / '.tools/native-services-report.json'
FAILURE = ROOT / '.tools/native-services-failure.json'
EXPECTED = [
    {'cross_uid_snapshot': True, 'stopped_and_zombie_distinguished': True,
     'short_read_rejected': True, 'stdio_ps_locked_unveil': True},
    {'fixed_ps_cross_uid': True, 'ps_agrees_with_kernel_fixture': True,
     'accounting_name_is_not_service_identity': True},
]


def source_files():
    paths = [ROOT / 'tools/native-services/probe.c', Path(__file__),
             ROOT / 'tools/native-spike.py']
    for path in paths:
        if any(parent.is_symlink() for parent in path.parents if parent == ROOT or parent.is_relative_to(ROOT)):
            raise ValueError('symlinked research source directory')
        if path.is_symlink() or not path.is_file():
            raise ValueError('invalid research source input')
    return paths


class ServiceExperiment:
    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in source_files()}

    def prepare(self, config, report):
        source_files()
        VM.required(config, 'test ! -e /home/arxwall-services; install -d -m 755 /home/arxwall-services')
        VM.required(config, 'cat > /home/arxwall-services/probe.c', (ROOT / 'tools/native-services/probe.c').read_bytes())
        VM.required(config, 'cc -Wall -Wextra -Werror -O2 -o /home/arxwall-services/probe /home/arxwall-services/probe.c; cp /home/arxwall-services/probe /home/arxwall-services/arxsvcprobe; chmod 555 /home/arxwall-services/probe /home/arxwall-services/arxsvcprobe', timeout=120)
        report['kind'] = 'native-service-primitive-research-not-runtime-or-m1-acceptance'
        files = ['/home/arxwall-services/probe', '/bin/ps', '/usr/include/sys/sysctl.h',
                 '/usr/include/sys/proc.h', '/etc/rc.d/rc.subr', '/usr/sbin/rcctl', '/bsd']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files) or any(len(value) != 64 or any(c not in '0123456789abcdef' for c in value) for value in hashes):
            raise ValueError('invalid native source hashes')
        report['service_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        # Avoid rc scripts even in this experiment's comparison baseline.
        VM.SNAPSHOTS = dict(VM.SNAPSHOTS, services='/bin/ps -A -o ucomm= | /usr/bin/sort -u')
        report['service_baseline'] = 'accounting-name set; no rc script evaluation or health assertion'

    def probe(self, config, report):
        rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-services/probe', timeout=60)
        try:
            results = [json.loads(line) for line in out.splitlines()]
        except (ValueError, UnicodeDecodeError):
            results = []
        # Store only the expected bounded boolean outcomes, never native inventory.
        passed = rc == 0 and not err and results == EXPECTED
        report['probes']['service-primitive'] = {'exit': rc, 'passed': passed}
        if not passed:
            # Bounded assertion locations/errno only, never arbitrary stderr.
            diagnostics = err.decode(errors='replace').splitlines()
            report['probes']['service-primitive']['assertions'] = [
                line for line in diagnostics[:2]
                if re.fullmatch(r'service-probe assertion line [0-9]{1,4} errno [0-9]{1,4}', line)]
        report['service_primitive_passed'] = passed
        if passed:
            report['service_outcomes'] = results
        print('Native service primitive: ' + ('passed' if passed else 'failed'), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the research candidate before qualification')
        VM.run(None, ServiceExperiment(), REPORT, FAILURE)
        receipt = json.loads(REPORT.read_text())
        if not receipt['service_primitive_passed'] or not receipt['observation_snapshot_unchanged']:
            raise SystemExit('Service research failed; no runtime support claimed.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Service research failed; no raw credentials or inventories printed.')
