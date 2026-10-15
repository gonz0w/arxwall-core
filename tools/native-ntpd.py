#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fixed ntpd authority research in the owned isolated VM; no health collector."""
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('native_spike', ROOT / 'tools/native-spike.py')
VM = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VM)
REPORT = ROOT / '.tools/native-ntpd-report.json'
FAILURE = ROOT / '.tools/native-ntpd-failure.json'
PRIVATE = ROOT / '.tools/native-ntpd-private.json'
SNAPSHOT_PRIVATE = ROOT / '.tools/native-ntpd-snapshots-private.json'
KIND = 'native-ntpd-authority-and-owned-capture-research-not-functional-health-or-m1'
SELFTEST = {'version': 1, 'fixed_cases': 9, 'combined_cap': 65536,
            'deadline_ms': 200, 'cleanup_ms': 2000, 'owned_cleanup': True, 'native_owned_group_absence': True}


def source_files():
    paths = [ROOT / name for name in ('tools/native-ntpd.py', 'tools/native-ntpd/probe.c',
                                      'tools/native-spike.py', 'tools/tests/test_native_ntpd.py')]
    for path in paths:
        if path.is_symlink() or not path.is_file() or any(
                parent.is_symlink() for parent in path.parents if parent == ROOT or parent.is_relative_to(ROOT)):
            raise ValueError('invalid ntpd research source')
    return paths


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate research key')
        result[key] = value
    return result


def frame(data):
    if len(data) > 270000 or not data.endswith(b'\n'):
        raise ValueError('research frame limit or truncation')
    return json.loads(data, object_pairs_hook=unique)


def keys(value, names):
    return type(value) is dict and value.keys() == set(names.split())


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def selftest(value):
    return type(value) is dict and value == SELFTEST and all(
        type(value.get(k)) is type(v) for k, v in SELFTEST.items())


def observation(data, identity):
    value = frame(data)
    if not keys(value, 'version identity supplementary_groups socket connection command') or \
            type(value['version']) is not int or value['version'] != 1 or \
            type(value['identity']) is not int or value['identity'] != identity or \
            type(value['supplementary_groups']) is not int or value['supplementary_groups'] != 0:
        raise ValueError('research identity or shape')
    socket = value['socket']
    if not keys(socket, 'present safe_ancestry uid gid mode device inode') or \
            type(socket['present']) is not bool or socket['safe_ancestry'] is not True:
        raise ValueError('research endpoint metadata')
    for key in ('uid', 'gid', 'mode', 'device', 'inode'):
        if not integer(socket[key], -1 if key in ('uid', 'gid') else 0, (1 << 64) - 1):
            raise ValueError('research endpoint integer')
    if socket['present']:
        if socket['uid'] != 0 or not integer(socket['gid'], 0, (1 << 32) - 1) or \
                socket['mode'] > 0o7777 or not socket['inode'] or socket['mode'] & 0o0002:
            raise ValueError('unsafe research endpoint')
    elif [socket[k] for k in ('uid', 'gid', 'mode', 'device', 'inode')] != [-1, -1, 0, 0, 0]:
        raise ValueError('fabricated absent endpoint')
    connection = value['connection']
    if not keys(connection, 'outcome errno peer_observed peer_uid peer_gid') or \
            connection['outcome'] not in ('connected', 'absent', 'denied', 'refused', 'other-error') or \
            not integer(connection['errno'], 0, 255) or type(connection['peer_observed']) is not bool:
        raise ValueError('research connection')
    connected = connection['outcome'] == 'connected'
    if connected:
        if connection['errno'] != 0 or connection['peer_observed'] is not True or not socket['present'] or \
                not all(integer(connection[k], 0, (1 << 32) - 1) for k in ('peer_uid', 'peer_gid')):
            raise ValueError('unverified research connection')
    elif connection['errno'] == 0 or connection['peer_observed'] or \
            any(type(connection[k]) is not int or connection[k] != -1 for k in ('peer_uid', 'peer_gid')):
        raise ValueError('fabricated research peer')
    command = value['command']
    if not keys(command, 'status exit signal stdout_hex stderr_hex owned_cleanup') or \
            command['status'] not in ('completed', 'timeout', 'limit') or command['owned_cleanup'] is not True or \
            not integer(command['exit'], -1, 255) or not integer(command['signal'], 0, 127):
        raise ValueError('research command outcome')
    if (command['exit'] == -1) != (command['signal'] > 0):
        raise ValueError('research exit and signal conflict')
    total = 0
    for key in ('stdout_hex', 'stderr_hex'):
        encoded = command[key]
        if type(encoded) is not str or len(encoded) > 131072 or not re.fullmatch(r'(?:[0-9a-f]{2})*', encoded):
            raise ValueError('research capture encoding')
        total += len(encoded) // 2
    if total > 65536:
        raise ValueError('research combined capture limit')
    # A utility result is NOT used to infer errno, absence or synchronization.
    return value


def public_observation(value):
    return {'identity': 'root' if value['identity'] == 0 else 'collector-65534',
            'supplementary_groups': 0, 'endpoint_present': value['socket']['present'],
            'safe_endpoint_ancestry': value['socket']['safe_ancestry'],
            'connection_outcome': value['connection']['outcome'],
            'peer_credentials_observed': value['connection']['peer_observed'],
            'command_status': value['command']['status'], 'command_exit': value['command']['exit'],
            'command_signal': value['command']['signal'],
            'stdout_captured_bytes': len(value['command']['stdout_hex']) // 2,
            'stderr_captured_bytes': len(value['command']['stderr_hex']) // 2,
            'owned_command_group_cleanup': value['command']['owned_cleanup']}


def canonical_names(data):
    if not data or len(data) > 4 << 20 or not data.endswith(b'\n'):
        raise ValueError('incomplete process-name snapshot')
    rows = data.decode('ascii').splitlines()
    if len(rows) > 16384 or any(not row.strip() or len(row) > 4096 or
                               any(ord(c) < 32 or ord(c) > 126 for c in row) for row in rows):
        raise ValueError('invalid process-name snapshot')
    return ('\n'.join(sorted(set(rows))) + '\n').encode()


def private_snapshot(config, reader=None):
    # Only one native process supplies this census. Sorting in a guest pipeline
    # races sort's own appearance against ps; canonicalize on the host instead.
    values = (reader or VM.snapshot)(config)
    frames = json.loads(SNAPSHOT_PRIVATE.read_text()) if SNAPSHOT_PRIVATE.exists() else []
    frames.append({key: value.decode('utf-8') for key, value in values.items()})
    SNAPSHOT_PRIVATE.write_text(json.dumps(frames, indent=2) + '\n')
    SNAPSHOT_PRIVATE.chmod(0o600)
    values['services'] = canonical_names(values['services'])
    return values


class NTPExperiment:
    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in source_files()}

    def prepare(self, config, report):
        source_files()
        profile = VM.required(config, '/sbin/sysctl -n kern.ostype kern.osrelease hw.machine').decode().splitlines()
        if profile != ['OpenBSD', '7.9', 'amd64']:
            raise ValueError('unexpected ntpd native profile')
        report['ntpd_native_profile_verified'] = True
        VM.required(config, 'set -eu; test ! -e /home/arxwall-ntpd; install -d -m 755 /home/arxwall-ntpd')
        VM.required(config, 'cat > /home/arxwall-ntpd/probe.c', (ROOT / 'tools/native-ntpd/probe.c').read_bytes())
        VM.required(config, 'set -eu; cc -Wall -Wextra -Werror -O2 -o /home/arxwall-ntpd/probe /home/arxwall-ntpd/probe.c; chmod 555 /home/arxwall-ntpd/probe', timeout=120)
        report['kind'] = KIND
        report['compiler_version'] = VM.required(config, 'cc --version').decode().splitlines()
        files = ['/home/arxwall-ntpd/probe', '/usr/sbin/ntpctl', '/usr/include/sys/socket.h',
                 '/usr/include/sys/un.h', '/usr/include/sys/wait.h', '/usr/include/unistd.h',
                 '/usr/include/sys/sysctl.h', '/bsd']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files) or any(not re.fullmatch('[0-9a-f]{64}', h) for h in hashes):
            raise ValueError('invalid ntpd native hashes')
        report['ntpd_native_sha256'] = dict(zip(files, hashes, strict=True))
        report['private_ntpctl_dependencies'] = VM.required(config, 'ldd /usr/sbin/ntpctl').decode()
        report['native_manual_and_source'] = VM.required(config, '''set -eu
for file in /usr/share/man/man8/ntpctl.8 /usr/share/man/man8/ntpctl.8.gz /usr/src/usr.sbin/ntpd/control.c /usr/src/usr.sbin/ntpd/ntpd.h; do
 if test -f "$file"; then sha256 "$file"; else printf 'absent %s\n' "$file"; fi
done
''').decode().splitlines()
        # No rcctl/rc.d evaluation, even for a comparison inventory.
        VM.SNAPSHOTS = dict(VM.SNAPSHOTS, services='/bin/ps -A -o ucomm=',
                            **{'ntpd-files': '''set -eu
for file in /etc/ntpd.conf /var/db/ntpd.drift; do
 if test -f "$file"; then sha256 "$file"; else printf 'absent %s\n' "$file"; fi
done
'''})

    def probe(self, config, report):
        report['ntpd_authority_research_passed'] = False
        raw = {}
        parsed = {}
        try:
            for mode, uid in (('root', 0), ('collector', 65534)):
                rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-ntpd/probe ' + mode, timeout=15)
                raw[mode] = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
                if rc or err:
                    raise ValueError('native authority probe failed')
                parsed[mode] = observation(out, uid)
            if parsed['root']['socket'] != parsed['collector']['socket']:
                raise ValueError('native endpoint replaced during authority comparison')
            rc, out, err = VM.remote(config, 'ulimit -c 0; /home/arxwall-ntpd/probe selftest', timeout=20)
            raw['selftest'] = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
            result = frame(out)
            if rc or err or not selftest(result):
                raise ValueError('native capture selftest failed')
            refusals = ['/home/arxwall-ntpd/probe', '/home/arxwall-ntpd/probe unknown',
                        '/home/arxwall-ntpd/probe root extra',
                        "su -m nobody -c '/home/arxwall-ntpd/probe root'"]
            for script in refusals:
                rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=10)
                if rc != 1 or out or err:
                    raise ValueError('native authority or argument refusal failed')
            actual = VM.required(config, 'sha256 -q /usr/sbin/ntpctl').decode().strip()
            if actual != report['ntpd_native_sha256']['/usr/sbin/ntpctl']:
                raise ValueError('native utility changed')
            if not self.source_hashes().items() <= report['source_sha256'].items():
                raise ValueError('research source changed during execution')
            report['ntpd_authority_research_passed'] = True
            report['ntpd_authority'] = {mode: public_observation(value) for mode, value in parsed.items()}
            report['ntpd_capture_selftest'] = result
            report['ntpd_refusals'] = 4
            report['ntpd_same_endpoint'] = True
            report['ntpd_functional_health_qualified'] = False
            print('Native ntpd authority, nine owned capture cases and four refusals passed.', flush=True)
        finally:
            PRIVATE.write_text(json.dumps(raw, indent=2) + '\n')
            PRIVATE.chmod(0o600)


def qualified(receipt):
    if type(receipt) is not dict:
        return False
    authority = receipt.get('ntpd_authority')
    if not keys(authority, 'root collector'):
        return False
    for mode, label in (('root', 'root'), ('collector', 'collector-65534')):
        value = authority[mode]
        if not keys(value, 'identity supplementary_groups endpoint_present safe_endpoint_ancestry connection_outcome '
                    'peer_credentials_observed command_status command_exit command_signal stdout_captured_bytes '
                    'stderr_captured_bytes owned_command_group_cleanup') or value['identity'] != label or \
                type(value['supplementary_groups']) is not int or value['supplementary_groups'] != 0 or \
                type(value['endpoint_present']) is not bool or value['safe_endpoint_ancestry'] is not True or \
                type(value['peer_credentials_observed']) is not bool or value['owned_command_group_cleanup'] is not True or \
                value['connection_outcome'] not in ('connected', 'absent', 'denied', 'refused', 'other-error') or \
                value['command_status'] not in ('completed', 'timeout', 'limit') or \
                not integer(value['command_exit'], -1, 255) or not integer(value['command_signal'], 0, 127) or \
                not integer(value['stdout_captured_bytes'], 0, 65536) or not integer(value['stderr_captured_bytes'], 0, 65536) or \
                value['stdout_captured_bytes'] + value['stderr_captured_bytes'] > 65536 or \
                (value['command_exit'] == -1) != (value['command_signal'] > 0) or \
                (value['connection_outcome'] == 'connected') != value['peer_credentials_observed'] or \
                value['peer_credentials_observed'] and not value['endpoint_present']:
            return False
    if authority['root']['endpoint_present'] != authority['collector']['endpoint_present']:
        return False
    snapshots = receipt.get('snapshots')
    if not keys(snapshots, 'config-files pf-rules forwarding routes services ntpd-files'):
        return False
    for name, value in snapshots.items():
        if type(value) is not dict or value.get('topology_unchanged' if name == 'routes' else 'unchanged') is not True:
            return False
        if any(type(value.get(k)) is not str or not re.fullmatch('[0-9a-f]{64}', value[k])
               for k in ('before_sha256', 'after_sha256')):
            return False
        if name != 'routes' and value['before_sha256'] != value['after_sha256']:
            return False
    if type(receipt.get('source_revision')) is not str or not re.fullmatch('[0-9a-f]{40}', receipt['source_revision']):
        return False
    return receipt.get('kind') == KIND and receipt.get('working_tree_dirty') is False and \
        receipt.get('ntpd_native_profile_verified') is True and \
        receipt.get('ntpd_authority_research_passed') is True and \
        receipt.get('ntpd_same_endpoint') is True and receipt.get('ntpd_functional_health_qualified') is False and \
        receipt.get('ntpd_refusals') == 4 and type(receipt.get('ntpd_refusals')) is int and \
        selftest(receipt.get('ntpd_capture_selftest')) and \
        receipt.get('observation_snapshot_unchanged') is True and receipt.get('bootstrap_key_rejected') is True and \
        receipt.get('vm_teardown') is True and receipt.get('baseline_unchanged') is True


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the research candidate before qualification')
        PRIVATE.unlink(missing_ok=True)
        SNAPSHOT_PRIVATE.unlink(missing_ok=True)
        # Keep the shared VM runner unchanged; this scoped wrapper preserves the
        # original raw snapshots privately and canonicalizes only services.
        original_snapshot = VM.snapshot
        VM.snapshot = lambda config: private_snapshot(config, original_snapshot)
        VM.run(None, NTPExperiment(), REPORT, FAILURE)
        if not qualified(json.loads(REPORT.read_text())):
            raise ValueError('incomplete native authority qualification')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Ntpd authority research failed; private artifacts retained, no health support claimed.')
