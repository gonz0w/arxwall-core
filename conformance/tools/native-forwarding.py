#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Isolated native routed-peer fixture; actual product failure tests remain separate."""
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT.parent
REPORT = ROOT / '.tools/native-forwarding-report.json'
FAILURE = ROOT / '.tools/native-forwarding-failure.json'
ROLES = ('gateway', 'source', 'destination')
FLAGS = ('topology_passed', 'negative_controls_passed', 'traffic_passed',
         'preservation_passed', 'unprivileged_peers', 'bootstrap_key_rejected',
         'owned_server_stopped', 'vm_teardown', 'listeners_closed',
         'baseline_unchanged', 'source_inputs_unchanged', 'observer_refusals_passed',
         'pf_version_controls_passed', 'pf_version_preservation_passed', 'stream_readiness_passed')
DIRECTORY = '/home/arxwall-forwarding'
BIN = DIRECTORY + '/peer'
PF_BIN = DIRECTORY + '/pf-version'
RUN = DIRECTORY + '/run'
PEER_FAILURES = {}
READY_SECONDS = 10
SNAPSHOT_FIELDS = ('config-files', 'pf-rules', 'forwarding', 'routes', 'services', 'fixture-config', 'pf-status')
GATEWAY_RULES = '''set skip on lo
block all
pass quick on vio0
pass quick on { vio1, vio2 } inet6 proto icmp6
pass in quick on vio1 inet proto tcp from 198.18.0.2 to 198.18.1.2 port 46464 flags S/SA keep state label "fixture-v4"
pass in quick on vio1 inet6 proto tcp from fd00:6172:7800:1::2 to fd00:6172:7800:2::2 port 46464 flags S/SA keep state label "fixture-v6"
pass out quick on vio2 inet proto tcp from 198.18.0.2 to 198.18.1.2 port 46464 flags S/SA keep state label "fixture-out-v4"
pass out quick on vio2 inet6 proto tcp from fd00:6172:7800:1::2 to fd00:6172:7800:2::2 port 46464 flags S/SA keep state label "fixture-out-v6"
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def selected_inputs():
    groups = {'core': (CORE, ('tools/native-spike.py', 'tools/native-vm.json')),
              'conformance': (ROOT, ('tools/native-forwarding.py', 'tools/native-forwarding/peer.c',
                                    'tools/native-forwarding/pf-version.c',
                                    'tools/tests/test_native_forwarding.py', 'Makefile'))}
    selected = {}
    for name, (root, paths) in groups.items():
        selected[name] = []
        for value in paths:
            path = root / value
            if path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents):
                raise ValueError('invalid fixture input')
            selected[name].append({'path': value, 'sha256': digest(path)})
    return selected


def network_args(role, work):
    if role not in ROLES or any(c in str(work) for c in (',', '\n', '\r')):
        raise ValueError('invalid owned topology')
    sides = ('source', 'destination') if role == 'gateway' else (role,)
    args = []
    for side in sides:
        path = work / (side + '.sock')
        if len(str(path).encode()) > 100:
            raise ValueError('owned socket path too long')
        segment = 1 if side == 'source' else 2
        endpoint = 1 if role == 'gateway' else 2
        name = 'data' + str(segment)
        args += ['-netdev', f'stream,id={name},server={"on" if role == "gateway" else "off"},addr.type=unix,addr.path={path}',
                 '-device', f'virtio-net-pci,netdev={name},mac=52:54:0{segment}:00:00:0{endpoint}']
    return args


def strict_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate peer field')
        result[key] = value
    return result


def peer_result(status, output, mode, count=1, connections=1, allowed=True):
    if len(output) > 2048:
        raise ValueError('oversized peer result')
    v = json.loads(output, object_pairs_hook=strict_pairs)
    fields = {'version', 'family', 'mode', 'connections', 'exchanges', 'elapsed_ms', 'max_echo_ms', 'reason', 'passed'}
    if not isinstance(v, dict) or set(v) != fields or type(v['version']) is not int or v['version'] != 1:
        raise ValueError('invalid peer envelope')
    integers = ('family', 'connections', 'exchanges', 'elapsed_ms', 'max_echo_ms')
    ceiling = 300000 if mode in ('long4', 'long6') else 150000
    if any(type(v[k]) is not int or not 0 <= v[k] <= ceiling for k in integers):
        raise ValueError('invalid peer integers')
    if (v['family'] != int(mode[-1]) or v['mode'] != mode or v['passed'] is not allowed or
            status != (0 if allowed else 1) or v['max_echo_ms'] > 3000 or
            v['connections'] != (connections if allowed else 0) or
            v['exchanges'] != (count if allowed else 0) or
            v['reason'] != ('none' if allowed else 'connect')):
        raise ValueError('peer flow/count disagreement')
    if mode.startswith('stream') and allowed and not 50000 <= v['elapsed_ms'] <= 120000:
        raise ValueError('insufficient bounded stream window')
    if mode.startswith('long') and allowed and (count != 1800 or connections != 1 or not 180000 <= v['elapsed_ms'] <= 240000):
        raise ValueError('insufficient bounded extended stream window')
    return v


def pf_version_result(status, output):
    if status != 0 or len(output) > 1024:
        raise ValueError('invalid PF observer exit/size')
    v = json.loads(output, object_pairs_hook=strict_pairs)
    fields = {'version', 'scope', 'generation', 'queue_count', 'uid', 'gid', 'groups',
              'read_only', 'close_on_exec', 'descriptor_closed'}
    if not isinstance(v, dict) or set(v) != fields:
        raise ValueError('invalid PF observer envelope')
    if (any(type(v[k]) is not int for k in ('version', 'generation', 'queue_count', 'uid', 'gid', 'groups')) or
            v['version'] != 1 or v['scope'] != 'main-ruleset' or
            not 0 <= v['generation'] <= 0xffffffff or v['queue_count'] != 0 or
            v['uid'] != 65534 or v['gid'] != 65534 or v['groups'] != 0 or
            any(v[k] is not True for k in ('read_only', 'close_on_exec', 'descriptor_closed'))):
        raise ValueError('invalid PF observer scope/credentials/version')
    return v


def pf_version(vm, config):
    status, output, error = vm.remote(config, PF_BIN)
    if error:
        raise ValueError('unexpected PF observer diagnostic')
    return pf_version_result(status, output)


def valid_pf_versions(controls, window):
    """Recompute the contrast from observations; success booleans are insufficient."""
    try:
        names = {'before', 'repeat', 'after_reads', 'after_reload', 'reload_repeat'}
        if set(controls) != names | {'snapshots'} or set(window) != {'before', 'after'}:
            return False
        versions = {k: pf_version_result(0, json.dumps(controls[k]).encode())['generation'] for k in names}
        ends = {k: pf_version_result(0, json.dumps(window[k]).encode())['generation'] for k in window}
        if not (versions['before'] == versions['repeat'] == versions['after_reads'] and
                versions['before'] != versions['after_reload'] == versions['reload_repeat'] and
                versions['reload_repeat'] == ends['before'] == ends['after']):
            return False
        snapshots = controls['snapshots']
        if set(snapshots) != {'reads', 'reload'}:
            return False
        for rows in snapshots.values():
            if set(rows) != {'pf-rules', 'pf-checksum'}:
                return False
            for row in rows.values():
                if (set(row) != {'before_sha256', 'after_sha256', 'unchanged'} or row['unchanged'] is not True or
                        not isinstance(row['before_sha256'], str) or
                        not re.fullmatch(r'[0-9a-f]{64}', row['before_sha256']) or
                        row['before_sha256'] != row['after_sha256']):
                    return False
        return True
    except (KeyError, TypeError, ValueError):
        return False


def qualified(report):
    if not all(report.get(key) is True for key in FLAGS):
        return False
    try:
        if (type(report['schema']) is not int or report['schema'] != 2 or report['profile'] != 'openbsd-7.9-amd64' or
                report['kind'] != 'native-forwarding-main-ruleset-version-not-management-failure-acceptance' or
                report['product_failure_tests_executed'] is not False or set(report['guests']) != set(ROLES)):
            return False
        if not valid_pf_versions(report['pf_version_controls'], report['pf_version_window']):
            return False
        return traffic_qualified(report['traffic'])
    except (KeyError, TypeError, ValueError):
        return False


def traffic_qualified(traffic, stream_prefix='stream'):
    if stream_prefix not in ('stream', 'long'):
        return False
    try:
        expected = set()
        for family in (4, 6):
            for key, mode, count, connections, allowed in (
                    (f'localdeny{family}', f'localdeny{family}', 1, 1, True),
                    (f'new{family}', f'new{family}', 1, 1, True),
                    (f'deny{family}', f'deny{family}', 1, 1, False),
                    (f'forwarding-off{family}', f'new{family}', 1, 1, False),
                    (f'recovered{family}', f'new{family}', 1, 1, True),
                    (f'stream{family}', f'{stream_prefix}{family}', 1800 if stream_prefix == 'long' else 600, 1, True),
                    (f'burst{family}', f'burst{family}', 32, 32, True)):
                expected.add(key)
                peer_result(0 if allowed else 1, json.dumps(traffic[key]).encode(), mode, count, connections, allowed)
        return set(traffic) == expected
    except (KeyError, TypeError, ValueError):
        return False


def prepare_network(vm, config, role):
    if role not in ROLES:
        raise ValueError('invalid owned topology')
    script = 'set -eu\n'
    if role == 'gateway':
        script += '''/sbin/ifconfig vio1 inet 198.18.0.1 prefixlen 24 up
/sbin/ifconfig vio2 inet 198.18.1.1 prefixlen 24 up
/sbin/ifconfig vio1 inet6 fd00:6172:7800:1::1 prefixlen 64
/sbin/ifconfig vio2 inet6 fd00:6172:7800:2::1 prefixlen 64
/sbin/sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1
'''
    else:
        local, remote = (0, 1) if role == 'source' else (1, 0)
        script += f'''/sbin/ifconfig vio1 inet 198.18.{local}.2 prefixlen 24 up
/sbin/ifconfig vio1 inet6 fd00:6172:7800:{local + 1}::2 prefixlen 64
'''
    vm.required(config, script, timeout=60)
    prepare_neighbours(vm, config, role)
    # Resolve route next hops only after their permanent neighbours exist.
    # Replacing/deleting an already referenced cloned gateway is not this fixture.
    if role != 'gateway':
        vm.required(config, f'''set -eu
/sbin/route add -inet 198.18.{remote}.0/24 198.18.{local}.1
/sbin/route add -inet6 fd00:6172:7800:{remote + 1}::/64 fd00:6172:7800:{local + 1}::1
''')
    rules = GATEWAY_RULES if role == 'gateway' else 'set skip on lo\npass all\n'
    vm.required(config, 'cat > ' + DIRECTORY + '/pf.conf', rules.encode())
    vm.required(config, '/sbin/pfctl -nf ' + DIRECTORY + '/pf.conf')
    vm.required(config, '/sbin/pfctl -f ' + DIRECTORY + '/pf.conf')
    if not re.search(rb'^Status: Enabled', vm.required(config, '/sbin/pfctl -si'), re.M):
        vm.required(config, '/sbin/pfctl -e')


def prepare_neighbours(vm, config, role):
    """Pin only owned data peers, including their scoped EUI-64 link-local address."""
    if role not in ROLES:
        raise ValueError('invalid owned topology')
    sides = (1, 2) if role == 'gateway' else ((1,) if role == 'source' else (2,))
    endpoint = 2 if role == 'gateway' else 1
    script = 'set -eu\n'
    for side in sides:
        interface = 'vio' + str(side) if role == 'gateway' else 'vio1'
        mac = f'52:54:0{side}:00:00:0{endpoint}'
        script += f'/usr/sbin/arp -s 198.18.{side - 1}.{endpoint} {mac}\n'
        for address in (f'fd00:6172:7800:{side}::{endpoint}',
                        f'fe80::5054:{side}ff:fe00:{endpoint}%{interface}'):
            script += f'/usr/sbin/ndp -s {address} {mac}\n'
    vm.required(config, script, timeout=60)
    verify_neighbours(vm, config, role)


def verify_neighbours(vm, config, role):
    # A successful setter alone does not prove a permanent cache entry.
    if role not in ROLES:
        raise ValueError('invalid owned topology')
    sides = (1, 2) if role == 'gateway' else ((1,) if role == 'source' else (2,))
    endpoint = 2 if role == 'gateway' else 1
    expected = []
    for side in sides:
        interface = 'vio' + str(side) if role == 'gateway' else 'vio1'
        mac = f'52:54:0{side}:00:00:0{endpoint}'
        expected += [(f'fd00:6172:7800:{side}::{endpoint}', mac, interface),
                     (f'fe80::5054:{side}ff:fe00:{endpoint}%{interface}', mac, interface)]
    rows = [line.split() for line in vm.required(config, '/usr/sbin/ndp -an').decode().splitlines()]
    for address, mac, interface in expected:
        matches = [row for row in rows if row and row[0] == address]
        if len(matches) != 1 or matches[0][1:4] != [mac, interface, 'permanent']:
            raise ValueError('owned IPv6 neighbour is not permanently pinned')


def snapshot_result(output):
    """Length framing retains every command byte, including trailing newlines."""
    prefix = b'ARXWALL-FWD-SNAPSHOT 1\n'
    if len(output) > 524288 or not output.startswith(prefix):
        raise ValueError('invalid native snapshot envelope')
    offset = len(prefix)
    values = {}
    for field in SNAPSHOT_FIELDS:
        end = output.find(b'\n', offset, offset + 80)
        if end == -1:
            raise ValueError('missing native snapshot header')
        header = output[offset:end].split(b' ')
        if (len(header) != 2 or header[0] != field.encode() or
                not re.fullmatch(rb'0|[1-9][0-9]{0,4}', header[1])):
            raise ValueError('invalid native snapshot field/length')
        length = int(header[1])
        offset = end + 1
        if length > 65536 or len(output) - offset < length:
            raise ValueError('incomplete/oversized native snapshot field')
        values[field] = output[offset:offset + length]
        offset += length
    if offset != len(output):
        raise ValueError('unexpected native snapshot suffix')
    return values


def snapshot(vm, config):
    # One handshake per guest: source/destination streams must still be active
    # after all baseline reads. No artifact is written and no gate is skipped.
    if set(vm.SNAPSHOTS) != set(SNAPSHOT_FIELDS[:5]):
        raise ValueError('unreviewed bootstrap snapshot commands')
    scripts = dict(vm.SNAPSHOTS)
    scripts['fixture-config'] = 'sha256 ' + DIRECTORY + '/pf.conf'
    scripts['pf-status'] = '/sbin/pfctl -vsi'
    script = "set -eu\nexport LC_ALL=C\nprintf 'ARXWALL-FWD-SNAPSHOT 1\\n'\n"
    for field in SNAPSHOT_FIELDS:
        # The sentinel protects trailing newlines from command substitution.
        # LC_ALL=C makes shell lengths byte lengths for this native text output.
        script += ("value=$( (\nset -eu\n" + scripts[field] +
                   "\n); status=$?; printf '\\001'; exit \"$status\")\n"
                   "value=${value%?}\n"
                   "printf '%s %s\\n' '" + field + "' \"${#value}\"\n"
                   "printf '%s' \"$value\"\n")
    values = snapshot_result(vm.required(config, script, timeout=60))
    status = values.pop('pf-status').decode()
    checksum = re.findall(r'^Checksum:\s*(\S+)\s*$', status, re.M)
    if len(checksum) != 1:
        raise ValueError('missing independent PF checksum')
    values['pf-checksum'] = checksum[0].encode()
    return values


def core_baseline(vm, configs, pool):
    # Two workers own the streams. Use the other two for independent peers
    # while the controller reads the gateway. Join even on partial submission.
    pending = {}
    try:
        for role in ('source', 'destination'):
            pending[role] = pool.submit(snapshot, vm, configs[role])
        gateway = snapshot(vm, configs['gateway'])
    finally:
        concurrent.futures.wait(pending.values())
    return {'gateway': gateway, **{role: job.result() for role, job in pending.items()}}


def compare_snapshots(vm, before, after):
    if set(before) != set(after):
        raise ValueError('incomplete preservation snapshots')
    result = {}
    for key, value in before.items():
        same = vm.route_topology(value) == vm.route_topology(after[key]) if key == 'routes' else value == after[key]
        result[key] = {'before_sha256': hashlib.sha256(value).hexdigest(),
                       'after_sha256': hashlib.sha256(after[key]).hexdigest(), 'unchanged': same}
    return result


def peer_command(config, mode):
    log = config.parent / ('peer-' + mode + '.ssh.log')
    return (['ssh', '-v', '-E', str(log), '-F', str(config), 'spike',
             f"ulimit -c 0; su -m nobody -c '{BIN} {mode}'"], log)


def peer(vm, config, mode, count=1, connections=1, allowed=True):
    command, log = peer_command(config, mode)
    status, output, error = vm.command(
        command, timeout=150)
    try:
        if error:
            raise ValueError('unexpected peer diagnostic')
        return peer_result(status, output, mode, count, connections, allowed)
    except (TypeError, ValueError) as failure:
        PEER_FAILURES[mode] = {'exit': status, 'stdout': output.decode(errors='replace')[:2048],
                               'stderr': error.decode(errors='replace')[:512],
                               'private_ssh_tail': log.read_text(errors='replace')[-8192:] if log.exists() else ''}
        raise ValueError(f'{mode}: invalid native peer receipt (exit {status})') from failure


def stream_ready(output, family):
    if len(output) > 1024 or type(family) is not int or family not in (4, 6):
        raise ValueError('oversized stream readiness')
    v = json.loads(output, object_pairs_hook=strict_pairs)
    if (not isinstance(v, dict) or set(v) != {'version', 'family', 'ready', 'connections', 'exchanges'} or
            any(type(v[k]) is not int for k in ('version', 'family', 'connections', 'exchanges')) or
            v != {'version': 1, 'family': family, 'ready': True, 'connections': 1, 'exchanges': 1} or
            v['ready'] is not True):
        raise ValueError('invalid stream first-echo acknowledgement')


def stream_peer(vm, config, family, ready, prefix='stream'):
    if prefix not in ('stream', 'long'):
        raise ValueError('unreviewed stream profile')
    """Read readiness on the existing stream channel; never poll over another SSH."""
    mode = f'{prefix}{family}'
    command, log = peer_command(config, mode)
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(command, env=vm.environment(), stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=err, start_new_session=True)
        deadline = time.monotonic() + (270 if prefix == 'long' else 150)
        offset = None
        try:
            while process.poll() is None:
                if time.monotonic() > deadline or os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > 4096:
                    raise ValueError('bounded stream deadline/output failed')
                if offset is None:
                    head = os.pread(out.fileno(), 1025, 0)
                    newline = head.find(b'\n')
                    if newline != -1:
                        stream_ready(head[:newline], family)
                        offset = newline + 1
                        ready.set()
                    elif len(head) > 1024:
                        raise ValueError('unbounded stream acknowledgement')
                time.sleep(0.05)
            out.seek(0)
            err.seek(0)
            output, error = out.read(4097), err.read(4097)
            if offset is None or len(output) + len(error) > 4096 or error:
                raise ValueError('missing stream acknowledgement or invalid diagnostic')
            return peer_result(process.returncode, output[offset:], mode, 1800 if prefix == 'long' else 600, 1)
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            PEER_FAILURES[mode] = {'exit': process.poll(), 'stdout': os.pread(out.fileno(), 2048, 0).decode(errors='replace'),
                                   'stderr': os.pread(err.fileno(), 512, 0).decode(errors='replace'),
                                   'private_ssh_tail': log.read_text(errors='replace')[-8192:] if log.exists() else ''}
            raise ValueError(f'{mode}: native readiness/final receipt failed') from failure
        finally:
            vm.stop(process)


def start_streams(vm, config, pool, prefix='stream'):
    if prefix not in ('stream', 'long'):
        raise ValueError('unreviewed stream profile')
    # Both streams run concurrently, but each SSH launch/readiness is completed
    # before initiating the next handshake. Never retry a partial stream.
    streams = {}
    for family in (4, 6):
        ready = threading.Event()
        args = (vm, config, family, ready) if prefix == 'stream' else (vm, config, family, ready, prefix)
        streams[family] = pool.submit(stream_peer, *args)
        if not ready.wait(READY_SECONDS):
            raise ValueError('established stream not ready')
    return streams


def committed_blob(root, revision, relative):
    """Read a component-relative source path from its shared repository commit."""
    path = PurePosixPath(relative)
    if (not relative or path.is_absolute() or str(path) != relative or
            any(part in ('.', '..') for part in path.parts)):
        raise ValueError('invalid component-relative committed source')
    # Git's explicit :./ syntax resolves against cwd, unlike :path which always
    # starts at the repository root. Receipts keep component-relative labels.
    return subprocess.check_output(['git', 'show', revision + ':./' + relative], cwd=root)


def run(profile=None):
    os.umask(0o077)
    REPORT.unlink(missing_ok=True)
    FAILURE.unlink(missing_ok=True)
    spec = importlib.util.spec_from_file_location('forwarding_vm', CORE / 'tools/native-spike.py')
    vm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vm)
    if (vm.PIN['release'], vm.PIN['cpu'], vm.PIN['memory_mib']) != ('7.9', 4, 4096):
        raise ValueError('unreviewed gateway fixture profile')
    selected = selected_inputs()
    if profile is not None:
        selected = profile.selected_inputs(selected)
    revisions = {}
    roots = (('core', CORE), ('conformance', ROOT)) if profile is None else profile.roots()
    for name, root in roots:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
            raise ValueError('commit all fixture candidates before native execution')
        revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        for item in selected[name]:
            blob = committed_blob(root, revisions[name], item['path'])
            if hashlib.sha256(blob).hexdigest() != item['sha256']:
                raise ValueError('uncommitted native selection')
    image = vm.fetch(None)
    version = vm.command(['qemu-system-x86_64', '--version'])[1].decode().splitlines()[0]
    if version != 'QEMU emulator version ' + vm.PIN['qemu_version']:
        raise ValueError('unreviewed QEMU version')
    report = {'schema': 2, 'kind': 'native-forwarding-main-ruleset-version-not-management-failure-acceptance',
              'revisions': revisions, 'selected_inputs': selected, 'qemu': version,
              'host': {'os': platform.system(), 'arch': platform.machine()},
              'base_sha256': vm.PIN['qcow2_sha256'], 'profile': 'openbsd-7.9-amd64',
              'topology': {'guests': list(ROLES), 'data_links': 2, 'backend': 'private-unix-stream',
                           'management': 'per-guest-restricted-user-net-loopback-ssh',
                           'host_mounts': False, 'host_bridge_or_tap': False, 'external_network': False,
                           'neighbours': 'fixed-static-arp-ndp-not-discovery-qualification'},
              'product_failure_tests_executed': False, 'traffic': {}, 'guests': {}}
    if profile is not None:
        profile.initialize(report)
    processes, ports, configs = {}, {}, {}
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
    phase = 'boot'
    before, after = {}, {}
    with tempfile.TemporaryDirectory(prefix='arxwall-fwd-', dir='/private/tmp') as directory:
        work = Path(directory)
        try:
            for index, role in enumerate(ROLES):
                guest = work / role
                guest.mkdir(mode=0o700)
                with socket.socket() as reservation:
                    reservation.bind(('127.0.0.1', 0))
                    ports[role] = reservation.getsockname()[1]
                args = vm.qemu_args(image, ports[role], guest)
                # Peers need no Go build; record their smaller fixture resources.
                if role != 'gateway':
                    args[args.index('-m') + 1] = '1024'
                    args[args.index('-smp') + 1] = '2'
                args[args.index('virtio-net-pci,netdev=net0')] += f',mac=52:54:00:00:00:0{index + 1}'
                args += network_args(role, work)
                with (guest / 'qemu.log').open('wb') as log:
                    processes[role] = subprocess.Popen(args, env=vm.environment(), stdout=log, stderr=log, start_new_session=True)
                report['guests'][role] = {'cpu': 4 if role == 'gateway' else 2,
                                         'memory_mib': 4096 if role == 'gateway' else 1024}
                if role == 'gateway':
                    deadline = time.monotonic() + 10
                    while not all((work / (side + '.sock')).exists() for side in ('source', 'destination')):
                        if time.monotonic() > deadline or processes[role].poll() is not None:
                            raise ValueError('private gateway link startup failed')
                        time.sleep(0.1)
            print('Booting three isolated OpenBSD peers; data paths use owned UNIX sockets.', flush=True)
            for role in ROLES:
                guest = work / role
                oldkey = vm.CACHE / ('openbsd-' + vm.PIN['release'] + '-host.id_rsa')
                config = vm.ssh_config(guest, ports[role], oldkey)
                vm.wait_for_boot(processes[role], config, budget=900)
                key = guest / 'ephemeral-key'
                if vm.command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)])[0]:
                    raise ValueError('private peer key generation failed')
                vm.required(config, 'umask 077; cat > /root/.ssh/authorized_keys', key.with_suffix('.pub').read_bytes())
                vm.required(config, vm.SSH_HARDENING)
                config = vm.ssh_config(guest, ports[role], key)
                vm.wait_for_boot(processes[role], config, budget=30)
                oldconfig = vm.ssh_config(guest, ports[role], oldkey)
                if vm.remote(oldconfig, 'true')[0] == 0:
                    raise ValueError('bootstrap key remains authorized')
                configs[role] = vm.ssh_config(guest, ports[role], key)
                report['guests'][role]['bootstrap_key_rejected'] = True
                report['guests'][role]['patches'] = vm.required(configs[role], 'syspatch -l').decode().splitlines()
                print(role + ': native profile and private management key passed.', flush=True)
            report['bootstrap_key_rejected'] = True
            report['topology_passed'] = True
            phase = 'prepare-private-fixture'
            for role, config in configs.items():
                vm.required(config, f'set -eu; test ! -e {DIRECTORY}; install -d -m 755 {DIRECTORY}; install -d -o nobody -g nobody -m 700 {RUN}')
                vm.required(config, f'cat > {DIRECTORY}/peer.c', (ROOT / 'tools/native-forwarding/peer.c').read_bytes())
                if vm.required(config, 'sha256 -q ' + DIRECTORY + '/peer.c').decode().strip() != digest(ROOT / 'tools/native-forwarding/peer.c'):
                    raise ValueError('staged native peer source changed')
                vm.required(config, f'set -eu; cc -Wall -Wextra -Werror -O2 -o {BIN} {DIRECTORY}/peer.c; chmod 555 {BIN}', timeout=120)
                report['guests'][role]['peer_sha256'] = vm.required(config, 'sha256 -q ' + BIN).decode().strip()
                commands = ['/usr/bin/cc', '/sbin/pfctl', '/sbin/ifconfig', '/sbin/route', '/sbin/sysctl', '/usr/sbin/arp', '/usr/sbin/ndp']
                hashes = vm.required(config, 'sha256 -q ' + ' '.join(commands)).decode().splitlines()
                if len(hashes) != len(commands) or any(not re.fullmatch(r'[0-9a-f]{64}', h) for h in hashes):
                    raise ValueError('invalid native tool hashes')
                report['guests'][role]['tools'] = [{'path': p, 'sha256': h} for p, h in zip(commands, hashes, strict=True)]
                rc, out, err = vm.remote(config, BIN + ' new4')
                if rc != 1 or out or err.strip() != b'fixed unprivileged peer operation required':
                    raise ValueError('peer root refusal failed')
                prepare_network(vm, config, role)
            report['unprivileged_peers'] = True
            if profile is not None:
                profile.prepare(vm, configs['gateway'], report)
            phase = 'pf-version-controls'
            gateway = configs['gateway']
            source = ROOT / 'tools/native-forwarding/pf-version.c'
            vm.required(gateway, f'cat > {DIRECTORY}/pf-version.c', source.read_bytes())
            if vm.required(gateway, f'sha256 -q {DIRECTORY}/pf-version.c').decode().strip() != digest(source):
                raise ValueError('staged PF observer source changed')
            vm.required(gateway, f'set -eu; cc -Wall -Wextra -Werror -O2 -o {PF_BIN} {DIRECTORY}/pf-version.c; chmod 555 {PF_BIN}', timeout=120)
            report['guests']['gateway']['pf_version_sha256'] = vm.required(gateway, 'sha256 -q ' + PF_BIN).decode().strip()
            headers = ['/usr/include/net/pfvar.h', '/usr/include/sys/ioctl.h', '/usr/include/unistd.h', '/usr/include/fcntl.h']
            hashes = vm.required(gateway, 'sha256 -q ' + ' '.join(headers)).decode().splitlines()
            if len(hashes) != len(headers) or any(not re.fullmatch(r'[0-9a-f]{64}', h) for h in hashes):
                raise ValueError('invalid native PF observer header hashes')
            report['guests']['gateway']['pf_version_headers'] = [{'path': p, 'sha256': h} for p, h in zip(headers, hashes, strict=True)]
            for command in (PF_BIN + ' unexpected', f"su -m nobody -c '{PF_BIN}'"):
                rc, out, err = vm.remote(gateway, command)
                if rc != 1 or out or err.strip() != b'fixed root bootstrap required':
                    raise ValueError('PF observer bootstrap/argument refusal failed')
            report['observer_refusals_passed'] = True
            baseline = snapshot(vm, gateway)
            controls = {'before': pf_version(vm, gateway), 'repeat': pf_version(vm, gateway)}
            read_snapshot = snapshot(vm, gateway)
            controls['after_reads'] = pf_version(vm, gateway)
            vm.required(gateway, '/sbin/pfctl -f ' + DIRECTORY + '/pf.conf')
            controls['after_reload'] = pf_version(vm, gateway)
            reload_snapshot = snapshot(vm, gateway)
            controls['reload_repeat'] = pf_version(vm, gateway)
            controls['snapshots'] = {
                label: {key: row for key, row in compare_snapshots(vm, baseline, current).items()
                        if key in ('pf-rules', 'pf-checksum')}
                for label, current in (('reads', read_snapshot), ('reload', reload_snapshot))}
            report['pf_version_controls'] = controls
            endpoint = controls['reload_repeat']
            report['pf_version_controls_passed'] = valid_pf_versions(controls, {'before': endpoint, 'after': endpoint})
            if not report['pf_version_controls_passed']:
                raise ValueError('PF main-ruleset read/reload contrast failed')
            print('Unprivileged read-only PF observer: stable reads and identical-rules reload contrast passed.', flush=True)
            # DAD and neighbour setup belong to preparation, never an assumed success.
            time.sleep(3)
            server_mode = 'serve' if profile is None else profile.server_mode
            vm.required(configs['destination'], f"su -m nobody -c '{BIN} {server_mode}'")
            phase = 'pre-baseline-negative-controls'
            for family in (4, 6):
                for mode, role in ((f'localdeny{family}', 'destination'), (f'new{family}', 'source')):
                    report['traffic'][mode] = peer(vm, configs[role], mode)
                report['traffic'][f'deny{family}'] = peer(vm, configs['source'], f'deny{family}', allowed=False)
                setting = 'net.inet.ip.forwarding' if family == 4 else 'net.inet6.ip6.forwarding'
                vm.required(configs['gateway'], '/sbin/sysctl ' + setting + '=0')
                report['traffic'][f'forwarding-off{family}'] = peer(vm, configs['source'], f'new{family}', allowed=False)
                if vm.required(configs['gateway'], 'uname -s').strip() != b'OpenBSD':
                    raise ValueError('separate management unavailable with forwarding disabled')
                vm.required(configs['gateway'], '/sbin/sysctl ' + setting + '=1')
                report['traffic'][f'recovered{family}'] = peer(vm, configs['source'], f'new{family}')
            report['negative_controls_passed'] = True
            print('Live-listener PF denials and separate IPv4/IPv6 forwarding-off/recovery controls passed.', flush=True)
            # Verify permanent neighbours survived the forwarding-off controls.
            # Already installed static entries must not be blindly added again.
            phase = 'pre-baseline-fixed-neighbours'
            for role, config in configs.items():
                verify_neighbours(vm, config, role)
            phase = 'read-only-preservation-window'
            if profile is not None:
                profile.start(vm, gateway, report)
            prefix = 'stream' if profile is None else profile.stream_prefix
            streams = start_streams(vm, configs['source'], pool, prefix)
            report['stream_readiness_passed'] = True
            print('Both established stream first-echo acknowledgements confirmed.', flush=True)
            if profile is not None and prefix == 'stream':
                before = core_baseline(vm, configs, pool)
            else:
                before = {role: snapshot(vm, config) for role, config in configs.items()}
            report['pf_version_window'] = {'before': pf_version(vm, gateway)}
            print('All baseline snapshots acquired.', flush=True)
            if any(f.done() for f in streams.values()):
                raise ValueError('streams ended before preservation/fresh-flow window')
            if profile is not None:
                profile.window(vm, configs, streams, report)
            # Each family's fresh flows must overlap both continuing streams.
            # Serialize SSH launches; simultaneous management handshakes are not this gate.
            for family in (4, 6):
                report['traffic'][f'burst{family}'] = peer(vm, configs['source'], f'burst{family}', 32, 32)
                print(f'Fresh IPv{family} burst passed.', flush=True)
            if any(f.done() for f in streams.values()):
                raise ValueError('fresh flows did not overlap established streams')
            for family, future in streams.items():
                report['traffic'][f'stream{family}'] = future.result(timeout=260 if prefix == 'long' else 120)
            report['traffic_passed'] = True
            if profile is not None:
                profile.finish(report)
            after = {role: snapshot(vm, config) for role, config in configs.items()}
            report['pf_version_window']['after'] = pf_version(vm, gateway)
            report['pf_version_preservation_passed'] = valid_pf_versions(controls, report['pf_version_window'])
            if not report['pf_version_preservation_passed']:
                raise ValueError('PF main-ruleset version changed inside forwarding window')
            report['snapshots'] = {role: compare_snapshots(vm, before[role], after[role]) for role in ROLES}
            report['preservation_passed'] = all(item['unchanged'] for rows in report['snapshots'].values() for item in rows.values())
            if not report['preservation_passed']:
                raise ValueError('read-only native fixture changed')
            count = 1800 if prefix == 'long' else 600
            print(f'Both {count}-echo established connections and 32 fresh connections per family passed; snapshots unchanged.', flush=True)
            phase = 'owned-server-cleanup'
            pid = vm.required(configs['destination'], 'cat ' + RUN + '/server.pid').decode().strip()
            if not re.fullmatch(r'[1-9][0-9]{0,8}', pid):
                raise ValueError('invalid owned server pid')
            identity = vm.required(configs['destination'], f'ps -p {pid} -o uid=,ucomm=').decode().split()
            if identity != ['32767', 'peer']:
                raise ValueError('owned server identity changed')
            vm.required(configs['destination'], 'kill -TERM ' + pid)
            deadline = time.monotonic() + 10
            while vm.remote(configs['destination'], f'kill -0 {pid}')[0] == 0:
                if time.monotonic() > deadline:
                    raise ValueError('owned peer did not stop')
                time.sleep(0.2)
            vm.required(configs['destination'], 'test ! -e ' + RUN + '/server.pid')
            report['owned_server_stopped'] = True
        except (OSError, ValueError, subprocess.SubprocessError, TimeoutError) as error:
            report['failure'] = {'phase': phase, 'exception': type(error).__name__,
                                 'message': str(error)[:512], 'private_last_command': vm.LAST_COMMAND,
                                 'private_peer_failures': dict(PEER_FAILURES)}
            # Exact captured route bytes remain private; a later diagnostic can
            # differ again and must not be substituted for the failing snapshots.
            report['failure']['private_route_snapshots'] = {
                stage: {role: values['routes'].decode(errors='replace')
                        for role, values in snapshots.items() if 'routes' in values}
                for stage, snapshots in (('before', before), ('after', after))}
            # Preserve bounded read-only diagnostics privately before disposing guests.
            report['failure']['private_network'] = {}
            for role, config in configs.items():
                rows = {}
                for name, command in (
                        ('interfaces', '/sbin/ifconfig'), ('routes', '/usr/bin/netstat -rn'),
                        ('neighbours', '/usr/sbin/arp -an; /usr/sbin/ndp -an'),
                        ('rules', '/sbin/pfctl -vvsr'), ('states', '/sbin/pfctl -ss'),
                        ('status', '/sbin/pfctl -vsi'),
                        ('authlog', 'tail -n 30 /var/log/authlog'),
                        ('ssh-limits', '/usr/sbin/sshd -T | /usr/bin/egrep \'^(maxstartups|maxsessions|persource|channeltimeout)\''),
                        ('forwarding', '/sbin/sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding')):
                    try:
                        status, output, diagnostic = vm.remote(config, command, timeout=10)
                        rows[name] = {'exit': status, 'stdout': output.decode(errors='replace')[:8192],
                                      'stderr': diagnostic.decode(errors='replace')[:512]}
                    except (OSError, subprocess.SubprocessError):
                        rows[name] = {'unavailable': True}
                report['failure']['private_network'][role] = rows
            raise
        finally:
            if profile is not None:
                profile.close(vm)
            for process in processes.values():
                vm.stop(process)
            pool.shutdown(wait=True, cancel_futures=True)
            report['vm_teardown'] = all(p.poll() is not None for p in processes.values()) and len(processes) == 3
            closed = True
            for port in ports.values():
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=1):
                        closed = False
                except ConnectionRefusedError:
                    pass
                except OSError:
                    closed = False
            report['listeners_closed'] = closed and len(ports) == 3
            vm.verify(image, vm.PIN['qcow2_sha256'])
            report['baseline_unchanged'] = True
            current = selected_inputs()
            if profile is not None:
                current = profile.selected_inputs(current)
            report['source_inputs_unchanged'] = current == selected
            destination = FAILURE if 'failure' in report else REPORT
            destination.write_text(json.dumps(report, indent=2) + '\n')
    if not (qualified(report) if profile is None else profile.qualified(report)):
        raise ValueError('incomplete native forwarding fixture qualification')
    print('Qualified scoped peer fixture; three VMs disposed and immutable base verified.', flush=True)


if __name__ == '__main__':
    try:
        run()
    except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
        raise SystemExit('Native peer fixture failed; private receipt retained, no product forwarding claim.')
