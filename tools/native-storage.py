#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fixed scratch-file publication research in a disposable OpenBSD VM only."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike_storage', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
KIND = 'native-storage-process-interruption-not-guardian-durability'
REPORT = ROOT / '.tools/native-storage-report.json'
FAILURE = ROOT / '.tools/native-storage-failure.json'
PRIVATE = ROOT / '.tools/native-storage-private.json'
SNAPSHOT_PROGRESS = ROOT / '.tools/native-storage-snapshot-progress.json'
STAGES = ('partial-write', 'file-synced', 'renamed', 'directory-synced')
OLD = b'ARXWALL-STORAGE-EXPERIMENT-V1\nold\n'
CANDIDATE = b'ARXWALL-STORAGE-EXPERIMENT-V1\ncandidate\n'
TRUE_FIELDS = ('invalid_fsync_ebadf', 'missing_rename_enoent', 'unwritable_create_eacces',
               'same_inode_lock_denies', 'replacement_inode_lock_succeeds', 'owned_children_reaped',
               'early_exit_reaped')
NATIVE_FILES = ('/home/arxwall-storage/probe', '/home/arxwall-storage/probe.c', '/bsd',
                '/usr/bin/cc', '/usr/lib/libc.a', '/usr/include/fcntl.h',
                '/usr/include/unistd.h', '/usr/include/sys/stat.h', '/usr/include/sys/mount.h',
                '/usr/include/sys/file.h', '/usr/include/sys/wait.h')


def integer(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate storage observation key')
        result[key] = value
    return result


def observation(data):
    if type(data) is not bytes or not 1 <= len(data) <= 8192 or not data.endswith(b'\n'):
        raise ValueError('invalid storage observation frame')
    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=pairs)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError('malformed storage observation') from error
    expected = {'version', 'identity', 'supplementary_groups', 'filesystem', 'block_size',
                'mount_flags', 'checkpoints', 'reader_refusals', 'remaining_entries',
                'power_loss_qualified'} | set(TRUE_FIELDS)
    if type(value) is not dict or set(value) != expected:
        raise ValueError('incomplete storage observation')
    for key, number in (('version', 1), ('identity', 65534), ('supplementary_groups', 0),
                        ('reader_refusals', 10), ('remaining_entries', 1)):
        if type(value[key]) is not int or value[key] != number:
            raise ValueError('incorrect storage observation count or identity')
    if value['filesystem'] != 'ffs' or value['power_loss_qualified'] is not False or \
            not integer(value['block_size'], 512, 65536) or \
            value['block_size'] & (value['block_size'] - 1) or \
            not integer(value['mount_flags'], 0, (1 << 64) - 1) or \
            any(value[key] is not True for key in TRUE_FIELDS):
        raise ValueError('incorrect storage profile or outcome')
    rows = value['checkpoints']
    if type(rows) is not list or len(rows) != 4:
        raise ValueError('missing storage interruption checkpoints')
    for index, row in enumerate(rows):
        keys = {'stage', 'before_kill_hex', 'after_kill_hex', 'stopped_sigstop', 'killed_sigkill', 'reaped'}
        record = (OLD if index < 2 else CANDIDATE).hex()
        if type(row) is not dict or set(row) != keys or row['stage'] != STAGES[index] or \
                row['before_kill_hex'] != record or row['after_kill_hex'] != record or \
                any(row[k] is not True for k in ('stopped_sigstop', 'killed_sigkill', 'reaped')):
            raise ValueError('incorrect storage interruption result')
    return value


def source_files():
    files = [ROOT / 'tools/native-storage.py', ROOT / 'tools/native-storage/probe.c']
    for path in files:
        if not path.is_file() or any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('invalid storage research source')
    return files


def current_source_hashes():
    files = source_files() + [ROOT / 'tools/native-spike.py']
    files += [p for p in sorted((ROOT / 'tools/native-spike').rglob('*')) if p.is_file()]
    files += [ROOT / p for p in ('tools/native-vm.json', 'go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json')]
    if any(not p.is_file() or any(q.is_symlink() for q in (p, *p.parents)) for p in files):
        raise ValueError('invalid storage experiment input')
    return {str(p.relative_to(ROOT)): VM.digest(p) for p in files}


def storage_snapshot(config):
    """Keep all inherited preservation gates and identify the exact failing step."""
    values = {}
    for name, script in VM.SNAPSHOTS.items():
        SNAPSHOT_PROGRESS.write_text(json.dumps({'active_step': name, 'completed_steps': list(values)}) + '\n')
        print('Storage preservation: ' + name, flush=True)
        values[name] = VM.required(config, script, timeout=60)
    SNAPSHOT_PROGRESS.write_text(json.dumps({'active_step': None, 'completed_steps': list(values)}) + '\n')
    return values


class StorageExperiment:
    def source_hashes(self):
        return {str(p.relative_to(ROOT)): VM.digest(p) for p in source_files()}

    def prepare(self, config, report):
        profile = VM.required(config, '/sbin/sysctl -n kern.ostype kern.osrelease hw.machine').decode().splitlines()
        if profile != ['OpenBSD', '7.9', 'amd64']:
            raise ValueError('unexpected storage research native profile')
        report['kind'] = KIND
        report['storage_profile_verified'] = True
        report['storage_research_passed'] = False
        VM.required(config, 'set -eu\ntest ! -e /home/arxwall-storage\ninstall -d -m 755 /home/arxwall-storage\n'
                    'install -d -m 700 -o 65534 -g 65534 /home/arxwall-storage/scratch')
        VM.required(config, 'umask 077; cat > /home/arxwall-storage/scratch/foreign', b'FOREIGN\n')
        VM.required(config, 'cat > /home/arxwall-storage/probe.c', (ROOT / 'tools/native-storage/probe.c').read_bytes())
        VM.required(config, 'set -eu\ncc -static -Wall -Wextra -Werror -O2 -o /home/arxwall-storage/probe '
                    '/home/arxwall-storage/probe.c\nchmod 555 /home/arxwall-storage/probe', timeout=120)
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(NATIVE_FILES)).decode().splitlines()
        if len(hashes) != len(NATIVE_FILES) or any(not re.fullmatch('[0-9a-f]{64}', h) for h in hashes):
            raise ValueError('invalid native storage input hashes')
        report['storage_native_sha256'] = dict(zip(NATIVE_FILES, hashes, strict=True))
        if report['storage_native_sha256']['/home/arxwall-storage/probe.c'] != self.source_hashes()['tools/native-storage/probe.c']:
            raise ValueError('staged storage source mismatch')

    def probe(self, config, report):
        raw = {}
        try:
            rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-storage/probe', timeout=40)
            raw['probe'] = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
            if rc or err:
                raise ValueError('native storage probe failed')
            result = observation(out)
            for script in ('/home/arxwall-storage/probe unknown',
                           "su -m nobody -c '/home/arxwall-storage/probe'"):
                rc, denied_out, denied_err = VM.remote(config, script, timeout=10)
                if rc != 1 or denied_out or denied_err:
                    raise ValueError('native storage entry refusal failed')
            # Independent base-utility read of the final fixed scratch pathname.
            final = VM.required(config, 'cat /home/arxwall-storage/scratch/confirmed')
            if final != CANDIDATE:
                raise ValueError('independent final record mismatch')
            VM.required(config, 'set -eu\nrm /home/arxwall-storage/scratch/confirmed\n'
                        'rmdir /home/arxwall-storage/scratch\ntest ! -e /home/arxwall-storage/scratch')
            report.update(storage_observation=result, storage_entry_refusals=2,
                          storage_final_record_independent=True, storage_scratch_removed=True,
                          storage_research_passed=True, storage_power_loss_qualified=False)
            print('Four storage interruption checkpoints, ten reader refusals and two lock controls passed.', flush=True)
        finally:
            PRIVATE.write_text(json.dumps(raw, indent=2) + '\n')
            PRIVATE.chmod(0o600)


def qualified(report):
    if type(report) is not dict:
        return False
    try:
        observation(json.dumps(report['storage_observation']).encode() + b'\n')
        if report['source_sha256'] != current_source_hashes():
            return False
    except (KeyError, TypeError, ValueError, OSError):
        return False
    for key in ('storage_profile_verified', 'storage_research_passed', 'storage_final_record_independent',
                'storage_scratch_removed', 'bootstrap_key_rejected', 'observation_snapshot_unchanged',
                'vm_teardown', 'baseline_unchanged'):
        if report.get(key) is not True:
            return False
    native = report.get('storage_native_sha256')
    if type(native) is not dict or set(native) != set(NATIVE_FILES) or \
            any(type(h) is not str or not re.fullmatch('[0-9a-f]{64}', h) for h in native.values()) or \
            native['/home/arxwall-storage/probe.c'] != report['source_sha256'].get('tools/native-storage/probe.c'):
        return False
    vm = report.get('vm')
    expected_vm = {'os': 'OpenBSD', 'release': '7.9', 'arch': 'amd64',
                   'baseline_sha256': VM.PIN['qcow2_sha256'], 'acceleration': 'TCG',
                   'qemu': 'QEMU emulator version ' + VM.PIN['qemu_version'],
                   'cpu': VM.PIN['cpu'], 'memory_mib': VM.PIN['memory_mib'],
                   'network': 'isolated-user-network-loopback-ssh', 'host_mounts': False}
    if type(vm) is not dict or any(type(vm.get(k)) is not type(v) or vm[k] != v for k, v in expected_vm.items()):
        return False
    snapshots = report.get('snapshots')
    if type(snapshots) is not dict or set(snapshots) != set(VM.SNAPSHOTS):
        return False
    for name, value in snapshots.items():
        if type(value) is not dict or value.get('topology_unchanged' if name == 'routes' else 'unchanged') is not True:
            return False
        if any(type(value.get(k)) is not str or not re.fullmatch('[0-9a-f]{64}', value[k])
               for k in ('before_sha256', 'after_sha256')):
            return False
        if name != 'routes' and value['before_sha256'] != value['after_sha256']:
            return False
    return (report.get('kind') == KIND and report.get('working_tree_dirty') is False
            and type(report.get('source_revision')) is str and bool(re.fullmatch('[0-9a-f]{40}', report['source_revision']))
            and type(report.get('storage_entry_refusals')) is int and report['storage_entry_refusals'] == 2
            and report.get('storage_power_loss_qualified') is False)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the storage research candidate first')
        current_source_hashes()
        VM.snapshot = storage_snapshot
        VM.run(None, StorageExperiment(), REPORT, FAILURE)
        receipt = json.loads(REPORT.read_text())
        receipt['storage_qualification_passed'] = qualified(receipt)
        REPORT.write_text(json.dumps(receipt, indent=2) + '\n')
        if not receipt['storage_qualification_passed']:
            raise ValueError('incomplete storage experiment qualification')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native storage research failed; private diagnostics retained. No durability claim.')
