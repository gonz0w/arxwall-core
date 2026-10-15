#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent release-pinned status protocol research; no product integration."""
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


NTP = module('ntpd_authority', 'tools/native-ntpd.py')
SOURCE = module('ntpd_source', 'tools/ntpd-source.py')
VM = NTP.VM
REPORT = ROOT / '.tools/native-ntpd-protocol-report.json'
FAILURE = ROOT / '.tools/native-ntpd-protocol-failure.json'
PRIVATE = ROOT / '.tools/native-ntpd-protocol-private.json'
KIND = 'native-release-pinned-ntpd-status-protocol-research-not-product-health-or-m1'
SELFTEST = {'version': 1, 'transport_cases': 19, 'fixed_request_checked': True, 'actual_right_send': True,
            'owned_children_reaped': True, 'privilege_regain_denied': True}
SOURCE_KEYS = ('tools/native-ntpd.py', 'tools/native-ntpd/probe.c', 'tools/native-spike.py',
               'tools/tests/test_native_ntpd.py', 'tools/native-ntpd-protocol.py',
               'tools/native-ntpd-protocol/probe.c', 'tools/ntpd-source.py', 'tools/ntpd-source.json',
               'tools/tests/test_native_ntpd_protocol.py')
NATIVE_KEYS = ('/home/arxwall-ntpd-protocol/probe', '/home/arxwall-ntpd-protocol/ntpd.h',
               '/home/arxwall-ntpd-protocol/ntp.h', '/home/arxwall-ntpd-protocol/log.h',
               '/usr/include/imsg.h', '/usr/bin/signify', '/etc/signify/openbsd-79-base.pub')
UINT = r'(0|[1-9][0-9]{0,9})'
PREFIX = re.compile(r'(?:(?P<vp>'+UINT+r')/(?P<p>'+UINT+r') peers valid, )?'
                    r'(?:(?P<vs>'+UINT+r')/(?P<s>'+UINT+r') sensors valid, )?'
                    r'(?:(?:constraint offset (?P<offset>-?(?:0|[1-9][0-9]{0,18}))s'
                    r'(?: \((?P<errors>'+UINT+r') errors\))?, )|(?P<unavailable>constraints configured but none available, ))?'
                    r'(?P<empty>no peers and no sensors configured\n)?', re.ASCII)
CLOCK = re.compile(r'(?:clock synced, stratum (?P<stratum>'+UINT+r')|'
                   r'clock unsynced(?:, clock offset is (?P<clock>-?(?:0|[1-9][0-9]{0,309})\.[0-9]{3})ms)?)\n', re.ASCII)


def source_files():
    paths = [ROOT / name for name in SOURCE_KEYS]
    for path in paths:
        if path.is_symlink() or not path.is_file() or any(
                p.is_symlink() for p in path.parents if p == ROOT or p.is_relative_to(ROOT)):
            raise ValueError('invalid protocol research source')
    return paths


def parse_text(data):
    if not data or len(data) > 65536 or not data.endswith(b'\n'):
        raise ValueError('status text framing')
    lines = data.splitlines()
    if len(lines) > 64 or any(len(line) > 4096 for line in lines):
        raise ValueError('status text line limit')
    text = data.decode('ascii')
    prefix = PREFIX.match(text)
    if prefix is None:
        raise ValueError('status prefix')
    clock = CLOCK.fullmatch(text[prefix.end():])
    if clock is None:
        raise ValueError('status clock grammar')
    p, vp, s, vs = (int(prefix[k] or '0') for k in ('p', 'vp', 's', 'vs'))
    errors = int(prefix['errors'] or '0')
    if any(v > (1 << 31)-1 for v in (p, vp, s, vs, errors)) or vp > p or vs > s or \
            (prefix['p'] is not None and p == 0) or (prefix['s'] is not None and s == 0) or \
            bool(prefix['empty']) != (p+s == 0) or (prefix['errors'] is not None and errors == 0):
        raise ValueError('status text count consistency')
    if prefix['offset'] is not None and not -(1 << 63) <= int(prefix['offset']) < 1 << 63:
        raise ValueError('status text constraint offset')
    stratum = None if clock['stratum'] is None else int(clock['stratum'])
    if stratum is not None and not 1 <= stratum <= 15:
        raise ValueError('status text stratum')
    offset = float(clock['clock']) if clock['clock'] is not None else None
    if offset is not None and not math.isfinite(offset):
        raise ValueError('status text nonfinite offset')
    return {'synced': stratum is not None, 'stratum': stratum, 'peers': p, 'valid_peers': vp,
            'sensors': s, 'valid_sensors': vs, 'constraint_mode': 'median' if prefix['offset'] is not None else
            'unavailable' if prefix['unavailable'] else 'none', 'constraint_errors': errors,
            'clock_offset_ms': offset}


def native_frame(data):
    value = NTP.frame(data)
    if not NTP.keys(value, 'version identity groups peer_root_pair locked_unveil_stdio status') or \
            type(value['version']) is not int or value['version'] != 1 or \
            type(value['identity']) is not int or value['identity'] != 65534 or \
            type(value['groups']) is not int or value['groups'] != 0 or \
            value['peer_root_pair'] is not True or value['locked_unveil_stdio'] is not True:
        raise ValueError('native protocol identity or envelope')
    status = value['status']
    if not NTP.keys(status, 'synced stratum peers valid_peers sensors valid_sensors constraints median_set '
                    'constraint_errors clock_offset_ms') or any(type(status[k]) is not bool for k in ('synced', 'constraints', 'median_set')):
        raise ValueError('native status shape')
    for key in ('peers', 'valid_peers', 'sensors', 'valid_sensors', 'constraint_errors'):
        if not NTP.integer(status[key], 0, (1 << 31)-1):
            raise ValueError('native status count')
    if not NTP.integer(status['stratum'], 0, 15) or status['synced'] and status['stratum'] == 0 or \
            status['valid_peers'] > status['peers'] or status['valid_sensors'] > status['sensors'] or \
            type(status['clock_offset_ms']) not in (float, int) or not math.isfinite(status['clock_offset_ms']):
        raise ValueError('native status consistency')
    return value


def selected_status(status):
    mode = 'median' if status['median_set'] else 'unavailable' if status['constraints'] else 'none'
    return {'synced': status['synced'], 'stratum': status['stratum'] if status['synced'] else None,
            **{key: status[key] for key in ('peers', 'valid_peers', 'sensors', 'valid_sensors')},
            'constraint_mode': mode, 'constraint_errors': status['constraint_errors'] if mode == 'median' else 0}


def agrees(before, text, after):
    a, b = before['status'], after['status']
    expected = selected_status(a)
    if selected_status(b) != expected or any(text.get(key) != value for key, value in expected.items()):
        return False
    if not a['synced']:
        offset = text['clock_offset_ms'] if text['clock_offset_ms'] is not None else 0.0
        lo, hi = sorted((a['clock_offset_ms'], b['clock_offset_ms']))
        if not lo-0.000500001 <= offset <= hi+0.000500001:
            return False
    return True


class ProtocolExperiment:
    def __init__(self, release_files):
        self.release_files = release_files

    def source_hashes(self):
        return {str(path.relative_to(ROOT)): VM.digest(path) for path in source_files()}

    def prepare(self, config, report):
        NTP.NTPExperiment().prepare(config, report)
        report['kind'] = KIND
        VM.required(config, 'set -eu; test ! -e /home/arxwall-ntpd-protocol; install -d -m 755 /home/arxwall-ntpd-protocol')
        for name in ('ntpd.h', 'ntp.h', 'log.h'):
            VM.required(config, 'cat > /home/arxwall-ntpd-protocol/' + name, self.release_files['usr.sbin/ntpd/' + name])
        VM.required(config, 'cat > /home/arxwall-ntpd-protocol/SHA256.sig', (SOURCE.CACHE / 'SHA256.sig').read_bytes())
        key = VM.required(config, 'sha256 -q /etc/signify/openbsd-79-base.pub').decode().strip()
        if key != SOURCE.PIN['public_key_sha256']:
            raise ValueError('unexpected native release verification key')
        VM.required(config, '/usr/bin/signify -V -q -e -p /etc/signify/openbsd-79-base.pub -x /home/arxwall-ntpd-protocol/SHA256.sig -m /home/arxwall-ntpd-protocol/verified-SHA256')
        digest = VM.required(config, 'sha256 -q /home/arxwall-ntpd-protocol/verified-SHA256').decode().strip()
        if digest != SOURCE.PIN['manifest_sha256']:
            raise ValueError('signed native manifest mismatch')
        files = ['/usr/include/imsg.h', '/usr/share/man/man8/ntpctl.8']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if hashes != [SOURCE.PIN['files']['lib/libutil/imsg.h'], SOURCE.PIN['files']['usr.sbin/ntpd/ntpctl.8']]:
            raise ValueError('installed ntpd ABI/manual differs from release research inputs')
        VM.required(config, 'cat > /home/arxwall-ntpd-protocol/probe.c', (ROOT / 'tools/native-ntpd-protocol/probe.c').read_bytes())
        VM.required(config, 'set -eu; cc -Wall -Wextra -Werror -O2 -I/home/arxwall-ntpd-protocol -o /home/arxwall-ntpd-protocol/probe /home/arxwall-ntpd-protocol/probe.c; chmod 555 /home/arxwall-ntpd-protocol/probe', timeout=120)
        paths = NATIVE_KEYS
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
        if len(hashes) != len(paths) or any(not re.fullmatch('[0-9a-f]{64}', h) for h in hashes):
            raise ValueError('invalid native protocol hashes')
        report['ntpd_protocol_native_sha256'] = dict(zip(paths, hashes, strict=True))
        for name in ('ntpd.h', 'ntp.h', 'log.h'):
            if report['ntpd_protocol_native_sha256']['/home/arxwall-ntpd-protocol/' + name] != SOURCE.PIN['files']['usr.sbin/ntpd/' + name]:
                raise ValueError('staged release header mismatch')
        report['release_source_pins'] = SOURCE.PIN
        report['release_manifest_native_signature_verified'] = True
        report['release_installed_imsg_and_manual_match'] = True

    def probe(self, config, report):
        report['ntpd_protocol_passed'] = False
        private = {}
        try:
            for mode in ('before', 'utility', 'after', 'selftest'):
                script = '/home/arxwall-ntpd/probe root' if mode == 'utility' else \
                    '/home/arxwall-ntpd-protocol/probe ' + ('selftest' if mode == 'selftest' else 'observe')
                rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=20)
                private[mode] = {'exit': rc, 'stdout': out.decode(errors='replace'), 'stderr': err.decode(errors='replace')}
                if rc or err:
                    raise ValueError('native protocol operation failed')
            before = native_frame(private['before']['stdout'].encode())
            after = native_frame(private['after']['stdout'].encode())
            utility = NTP.observation(private['utility']['stdout'].encode(), 0)
            command = utility['command']
            if command['status'] != 'completed' or command['exit'] != 0 or command['signal'] != 0 or command['stderr_hex']:
                raise ValueError('fixed reference utility did not complete')
            text = parse_text(bytes.fromhex(command['stdout_hex']))
            if not agrees(before, text, after):
                raise ValueError('independent native status brackets disagree')
            outcome = NTP.frame(private['selftest']['stdout'].encode())
            if outcome != SELFTEST or any(type(outcome.get(k)) is not type(v) for k, v in SELFTEST.items()):
                raise ValueError('native protocol selftest failed')
            for script in ('/home/arxwall-ntpd-protocol/probe', '/home/arxwall-ntpd-protocol/probe unknown',
                           '/home/arxwall-ntpd-protocol/probe observe extra',
                           "su -m nobody -c '/home/arxwall-ntpd-protocol/probe observe'"):
                rc, out, err = VM.remote(config, 'ulimit -c 0; ' + script, timeout=10)
                if rc != 1 or out or err:
                    raise ValueError('protocol entry refusal failed')
            fixed = {'/usr/sbin/ntpctl': report['ntpd_native_sha256']['/usr/sbin/ntpctl'],
                     '/home/arxwall-ntpd/probe': report['ntpd_native_sha256']['/home/arxwall-ntpd/probe'],
                     **report['ntpd_protocol_native_sha256']}
            after_hashes = VM.required(config, 'sha256 -q ' + ' '.join(fixed)).decode().splitlines()
            if after_hashes != list(fixed.values()):
                raise ValueError('native protocol or utility inputs changed')
            if not self.source_hashes().items() <= report['source_sha256'].items():
                raise ValueError('protocol sources changed during execution')
            report['ntpd_protocol_passed'] = True
            report['ntpd_status_observed'] = 'synchronized' if text['synced'] else 'unsynchronized'
            report['ntpd_native_bracket_agreement'] = True
            report['ntpd_protocol_selftest'] = outcome
            report['ntpd_protocol_refusals'] = 4
            report['ntpd_protocol_fixed_utility_exit'] = 0
            report['ntpd_root_connect_permanent_drop_stdio_reply'] = True
            report['ntpd_protocol_native_inputs_unchanged'] = True
            print('Native release-pinned status brackets, privilege drop, 19 transport cases and four refusals passed.', flush=True)
        finally:
            PRIVATE.write_text(json.dumps(private, indent=2) + '\n')
            PRIVATE.chmod(0o600)


def qualified(receipt):
    if type(receipt) is not dict or type(receipt.get('source_revision')) is not str or \
            not re.fullmatch('[0-9a-f]{40}', receipt['source_revision']):
        return False
    snapshots = receipt.get('snapshots')
    if not NTP.keys(snapshots, 'config-files pf-rules forwarding routes services ntpd-files'):
        return False
    for name, value in snapshots.items():
        if type(value) is not dict or value.get('topology_unchanged' if name == 'routes' else 'unchanged') is not True or \
                any(type(value.get(k)) is not str or not re.fullmatch('[0-9a-f]{64}', value[k])
                    for k in ('before_sha256', 'after_sha256')) or \
                name != 'routes' and value['before_sha256'] != value['after_sha256']:
            return False
    if receipt.get('release_source_pins') != SOURCE.PIN:
        return False
    inputs = receipt.get('source_sha256')
    native = receipt.get('ntpd_protocol_native_sha256')
    if type(inputs) is not dict or not set(SOURCE_KEYS) <= inputs.keys() or type(native) is not dict or \
            native.keys() != set(NATIVE_KEYS) or any(type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v)
                                                   for v in [*inputs.values(), *native.values()]):
        return False
    for name in ('ntpd.h', 'ntp.h', 'log.h'):
        if native['/home/arxwall-ntpd-protocol/' + name] != SOURCE.PIN['files']['usr.sbin/ntpd/' + name]:
            return False
    if native['/usr/include/imsg.h'] != SOURCE.PIN['files']['lib/libutil/imsg.h'] or \
            native['/etc/signify/openbsd-79-base.pub'] != SOURCE.PIN['public_key_sha256']:
        return False
    return receipt.get('kind') == KIND and receipt.get('working_tree_dirty') is False and \
        all(receipt.get(k) is True for k in ('ntpd_native_profile_verified', 'release_manifest_native_signature_verified',
            'release_installed_imsg_and_manual_match', 'ntpd_protocol_passed', 'ntpd_native_bracket_agreement',
            'ntpd_root_connect_permanent_drop_stdio_reply', 'ntpd_protocol_native_inputs_unchanged', 'observation_snapshot_unchanged',
            'bootstrap_key_rejected', 'vm_teardown', 'baseline_unchanged')) and \
        receipt.get('ntpd_status_observed') in ('synchronized', 'unsynchronized') and \
        type(receipt.get('ntpd_protocol_refusals')) is int and receipt['ntpd_protocol_refusals'] == 4 and \
        type(receipt.get('ntpd_protocol_fixed_utility_exit')) is int and receipt['ntpd_protocol_fixed_utility_exit'] == 0 and \
        receipt.get('ntpd_protocol_selftest') == SELFTEST and \
        all(type(receipt['ntpd_protocol_selftest'].get(k)) is type(v) for k, v in SELFTEST.items())


if __name__ == '__main__':
    os.umask(0o077)
    try:
        rc, changes, _ = VM.command(['git', '-C', str(ROOT), 'status', '--porcelain'])
        if rc or changes:
            raise ValueError('commit the protocol candidate before native qualification')
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        PRIVATE.unlink(missing_ok=True)
        release = SOURCE.fetch()
        NTP.SNAPSHOT_PRIVATE = ROOT / '.tools/native-ntpd-protocol-snapshots-private.json'
        NTP.SNAPSHOT_PRIVATE.unlink(missing_ok=True)
        original = VM.snapshot
        VM.snapshot = lambda config: NTP.private_snapshot(config, original)
        VM.run(None, ProtocolExperiment(release), REPORT, FAILURE)
        if not qualified(json.loads(REPORT.read_text())):
            raise ValueError('incomplete protocol qualification')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Ntpd protocol research failed; private artifacts retained, no product health claimed.')
