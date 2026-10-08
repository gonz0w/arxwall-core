#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# QEMU/SSH bootstrap adapted from BSD Cloud contributors, BSD-3-Clause.
"""Research-only isolated OpenBSD VM; no live gateway, host mount or product install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PIN = json.loads((ROOT / 'tools/native-vm.json').read_text())
CACHE = ROOT / '.tools/native-vm'
REPORT = ROOT / '.tools/native-spike-report.json'
FAILURE = ROOT / '.tools/native-spike-failure.json'
LAST_COMMAND = {}
MAX_OUTPUT = 48 << 20


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify(path, expected):
    if path.is_symlink() or not path.is_file() or digest(path) != expected:
        raise ValueError('native input verification failed')


def environment():
    return {'PATH': os.environ['PATH'], 'LANG': 'C', 'LC_ALL': 'C'}


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


def command(argv, timeout=30, data=None):
    global LAST_COMMAND
    LAST_COMMAND = {'tool': Path(argv[0]).name, 'exit': None}
    # Files bound in-memory capture; terminate a noisy group while it is running.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as incoming:
        if data is not None:
            incoming.write(data)
            incoming.seek(0)
        process = subprocess.Popen(argv, env=environment(), stdin=incoming,
                                   stdout=out, stderr=err, start_new_session=True)
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                if time.monotonic() >= deadline or os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > MAX_OUTPUT:
                    raise ValueError('native command deadline or output limit')
                time.sleep(0.05)
            if os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > MAX_OUTPUT:
                raise ValueError('native command output limit')
            out.seek(0)
            err.seek(0)
            stdout, stderr = out.read(MAX_OUTPUT), err.read(MAX_OUTPUT)
            LAST_COMMAND = {'tool': Path(argv[0]).name, 'exit': process.returncode,
                            'stdout': stdout[:4096].decode(errors='replace'), 'stderr': stderr[:4096].decode(errors='replace')}
            return process.returncode, stdout, stderr
        finally:
            stop(process)


def fetch(cache_from):
    if CACHE.is_symlink():
        raise ValueError('symlinked native cache')
    CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, asset in PIN['assets'].items():
        target = CACHE / name
        if target.is_symlink():
            raise ValueError('symlinked native asset')
        if not target.exists():
            if cache_from:
                original = cache_from / name
                verify(original, asset['sha256'])
                shutil.copyfile(original, target)
            else:
                partial = target.with_suffix('.part')
                request = urllib.request.Request(asset['url'], headers={'User-Agent': 'arxwall-native-spike'})
                with urllib.request.urlopen(request, timeout=60) as response, partial.open('wb') as output:
                    while block := response.read(1 << 20):
                        output.write(block)
                verify(partial, asset['sha256'])
                partial.replace(target)
            target.chmod(0o600)
        verify(target, asset['sha256'])
    image = CACHE / ('openbsd-' + PIN['release'] + '.qcow2')
    if image.is_symlink():
        raise ValueError('symlinked native image')
    if not image.exists():
        original = cache_from / image.name if cache_from else None
        if original and original.is_file():
            verify(original, PIN['qcow2_sha256'])
            shutil.copyfile(original, image)
        else:
            with image.open('wb') as output:
                subprocess.run(['zstd', '-dc', str(image) + '.zst'], env=environment(), stdout=output, check=True, timeout=120)
        image.chmod(0o400)
    verify(image, PIN['qcow2_sha256'])
    return image


def qemu_args(image, port, work):
    if any(',' in str(path) for path in (image, work)):
        raise ValueError('unsupported QEMU path')
    return ['qemu-system-x86_64', '-machine', 'pc,accel=tcg,hpet=off,smm=off', '-cpu', 'max',
            '-smp', str(PIN['cpu']), '-m', str(PIN['memory_mib']), '-snapshot', '-display', 'none', '-monitor', 'none',
            '-serial', 'file:' + str(work / 'serial.log'), '-rtc', 'base=utc,clock=host',
            '-netdev', 'user,id=net0,restrict=on,net=192.168.122.0/24,host=192.168.122.1,dns=192.168.122.3,dhcpstart=192.168.122.254,ipv6=off,hostfwd=tcp:127.0.0.1:' + str(port) + '-192.168.122.254:22',
            '-device', 'virtio-net-pci,netdev=net0', '-object', 'rng-builtin,id=rng0', '-device', 'virtio-rng-pci,rng=rng0',
            '-drive', 'file=' + str(image) + ',format=qcow2,if=virtio']


def ssh_config(work, port, key):
    def quote(path):
        return '"' + str(path).replace('\\', '\\\\').replace('"', '\\"') + '"'
    path = work / 'ssh_config'
    path.write_text('Host spike\n HostName 127.0.0.1\n User root\n Port ' + str(port)
                    + '\n IdentityFile ' + quote(key) + '\n IdentitiesOnly yes\n IdentityAgent none\n ForwardAgent no'
                    + '\n StrictHostKeyChecking accept-new\n UserKnownHostsFile ' + quote(work / 'known_hosts')
                    + '\n GlobalKnownHostsFile /dev/null\n BatchMode yes\n ConnectTimeout 5\n LogLevel ERROR\n')
    return path


def remote(config, script, data=None, timeout=30):
    return command(['ssh', '-F', str(config), 'spike', script], timeout, data)


def required(config, script, data=None, timeout=30):
    status, out, _ = remote(config, script, data, timeout)
    if status:
        raise ValueError('required research preparation failed')
    return out


SSH_HARDENING = r'''set -eu
cat > /etc/ssh/sshd_config <<'ARXWALL_SSH_CONFIG'
Port 22
AuthorizedKeysFile /root/.ssh/authorized_keys
AuthenticationMethods publickey
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
AllowUsers root
AllowTcpForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
UseDNS no
Subsystem sftp /usr/libexec/sftp-server
ARXWALL_SSH_CONFIG
/usr/sbin/sshd -t
kill -HUP "$(cat /var/run/sshd.pid)"
'''


SNAPSHOTS = {
    'config-files': r'''set -eu
for file in /etc/pf.conf /etc/rc.conf.local /etc/sysctl.conf /etc/hostname.vio0 /etc/resolv.conf /etc/ssh/sshd_config; do
    if test -f "$file"; then sha256 "$file"; else printf 'absent %s\n' "$file"; fi
done
''',
    'pf-rules': '/sbin/pfctl -sr',
    'forwarding': '/sbin/sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding',
    'routes': '/usr/bin/netstat -rn',
    'services': '/usr/sbin/rcctl ls started',
}


def route_topology(data):
    """Research comparison only: exclude mutable Ref/Use columns, fail on format drift."""
    header = ['Destination', 'Gateway', 'Flags', 'Refs', 'Use', 'Mtu', 'Prio', 'Iface']
    rows = []
    active = False
    for line in data.decode().splitlines():
        fields = line.split()
        if not fields:
            continue
        if line in ('Routing tables', 'Internet:', 'Internet6:'):
            active = False
            rows.append(line)
        elif fields == header:
            active = True
        elif active and len(fields) == 8 and fields[3].isdigit() and fields[4].isdigit():
            rows.append([fields[i] for i in (0, 1, 2, 5, 6, 7)])
        else:
            raise ValueError('unsupported research route format')
    if not active:
        raise ValueError('missing research route header')
    return rows


def snapshot(config):
    values = {name: required(config, script, timeout=60) for name, script in SNAPSHOTS.items()}
    return values


def wait_for_boot(process, config, budget=900):
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise ValueError('QEMU exited during boot')
        try:
            rc, out, _ = remote(config, 'uname -s; uname -r; uname -m', timeout=10)
        except ValueError:
            # A TCP forward can exist before SSH key exchange finishes under TCG.
            # Retain the overall boot deadline; a bounded connection timeout is transient.
            time.sleep(3)
            continue
        if rc == 0:
            if out.decode().splitlines() != ['OpenBSD', PIN['release'], 'amd64']:
                raise ValueError('unexpected native profile')
            return
        time.sleep(3)
    raise ValueError('OpenBSD boot deadline')


def run(cache_from, experiment=None, report_path=REPORT, failure_path=FAILURE):
    report_path.unlink(missing_ok=True)
    failure_path.unlink(missing_ok=True)
    image = fetch(cache_from)
    binary = ROOT / '.tools/build/native-go-probe'
    source = ROOT / 'tools/native-spike/boundary.c'
    if not binary.is_file():
        raise ValueError('cross-build the research executable first')
    status, version, _ = command(['qemu-system-x86_64', '--version'])
    qemu_version = version.decode().splitlines()[0]
    if status or qemu_version != 'QEMU emulator version ' + PIN['qemu_version']:
        raise ValueError('unreviewed QEMU version')
    source_hashes = {str(path.relative_to(ROOT)): digest(path) for path in
                     sorted((ROOT / 'tools/native-spike').rglob('*')) if path.is_file()}
    source_hashes['tools/native-spike.py'] = digest(Path(__file__))
    if experiment is not None:
        source_hashes.update(experiment.source_hashes())
    for name in ('tools/native-vm.json', 'go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json'):
        source_hashes[name] = digest(ROOT / name)
    _, revision, _ = command(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'])
    _, changes, _ = command(['git', '-C', str(ROOT), 'status', '--porcelain'])
    report = {'kind': 'research-spike-not-product-acceptance', 'schema': 1,
              'source_revision': revision.decode().strip(), 'working_tree_dirty': bool(changes),
              'source_sha256': source_hashes, 'go_binary_sha256': digest(binary),
              'vm': {'os': 'OpenBSD', 'release': PIN['release'], 'arch': 'amd64',
                     'baseline_sha256': PIN['qcow2_sha256'], 'qemu': qemu_version,
                     'host_arch': platform.machine(), 'acceleration': 'TCG', 'cpu': PIN['cpu'], 'memory_mib': PIN['memory_mib'],
                     'network': 'isolated-user-network-loopback-ssh', 'host_mounts': False}, 'probes': {}}
    with tempfile.TemporaryDirectory(prefix='spike-', dir=CACHE) as directory:
        work = Path(directory)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        config = ssh_config(work, port, CACHE / ('openbsd-' + PIN['release'] + '-host.id_rsa'))
        with (work / 'qemu.log').open('wb') as log:
            process = subprocess.Popen(qemu_args(image, port, work), env=environment(), stdout=log, stderr=log, start_new_session=True)
        try:
            print('Booting isolated OpenBSD research snapshot.', flush=True)
            phase = 'boot'
            wait_for_boot(process, config)
            phase = 'rotate-key'
            key = work / 'ephemeral-key'
            if command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)])[0]:
                raise ValueError('ephemeral key generation failed')
            report['ssh_pre_hardening'] = required(config, '/usr/sbin/sshd -T | grep -E "^(authorizedkeysfile|authenticationmethods|passwordauthentication|kbdinteractiveauthentication|permitemptypasswords|pubkeyauthentication) "').decode().splitlines()
            required(config, 'umask 077; cat > /root/.ssh/authorized_keys', key.with_suffix('.pub').read_bytes())
            # Fixture bootstrap only, before the read-only comparison baseline.
            # AuthenticationMethods blocks none/empty-password authentication too.
            required(config, SSH_HARDENING)
            config = ssh_config(work, port, key)
            wait_for_boot(process, config, budget=30)
            old_config = ssh_config(work, port, CACHE / ('openbsd-' + PIN['release'] + '-host.id_rsa'))
            if remote(old_config, 'true')[0] == 0:
                raise ValueError('public bootstrap key still authorized')
            report['bootstrap_key_rejected'] = True
            config = ssh_config(work, port, key)
            print('OpenBSD boot and private SSH rotation passed; staging probes.', flush=True)
            phase = 'stage'
            required(config, 'test ! -e /home/arxwall-native; install -d -m 755 /home/arxwall-native')
            required(config, 'cat > /home/arxwall-native/go-probe; chmod 555 /home/arxwall-native/go-probe', binary.read_bytes(), timeout=60)
            phase = 'compile'
            if experiment is None:
                required(config, 'cat > /home/arxwall-native/boundary.c', source.read_bytes())
                required(config, 'cc -Wall -Wextra -Werror -O2 -o /home/arxwall-native/boundary /home/arxwall-native/boundary.c', timeout=120)
            else:
                experiment.prepare(config, report)
            phase = 'snapshot-before'
            report['patches'] = required(config, 'syspatch -l').decode().splitlines()
            before = snapshot(config)
            probes = {
                'root-observation': '/home/arxwall-native/go-probe observe',
                'unprivileged-observation': "su -m nobody -c '/home/arxwall-native/go-probe observe'",
                'peer-root': '/home/arxwall-native/boundary peer-root',
                'peer-other': '/home/arxwall-native/boundary peer-other',
                'unveil': '/home/arxwall-native/boundary unveil',
                'pledged-go-runtime': '/home/arxwall-native/boundary go-stdio',
                'pledged-go-stdio-rpath': '/home/arxwall-native/boundary go-stdio-rpath',
                'pledged-go-stdio-ps': '/home/arxwall-native/boundary go-stdio-ps',
                'pledged-go-stdio-proc': '/home/arxwall-native/boundary go-stdio-proc',
                'pledged-go-stdio-rpath-proc': '/home/arxwall-native/boundary go-stdio-rpath-proc',
                'pledged-go-runtime-control': '/home/arxwall-native/boundary go-runtime-control',
                'pledged-go-observation': '/home/arxwall-native/boundary go-observe',
            }
            phase = 'probes'
            if experiment is None:
                for name, script in probes.items():
                    rc, out, err = remote(config, 'ulimit -c 0; ' + script, timeout=120)
                    value = {'exit': rc, 'stderr': err.decode(), 'stdout': out.decode()}
                    if rc == 0:
                        value['result'] = json.loads(out)
                    report['probes'][name] = value
                    print(name + ': exit ' + str(rc), flush=True)
            else:
                experiment.probe(config, report)
            phase = 'snapshot-after'
            after = snapshot(config)
            report['snapshots'] = {name: {'before_sha256': hashlib.sha256(before[name]).hexdigest(),
                                         'after_sha256': hashlib.sha256(after[name]).hexdigest(),
                                         'unchanged': before[name] == after[name]} for name in SNAPSHOTS}
            report['snapshots']['routes']['topology_unchanged'] = route_topology(before['routes']) == route_topology(after['routes'])
            report['observation_snapshot_unchanged'] = all(value.get('topology_unchanged', value['unchanged'])
                                                         for value in report['snapshots'].values())
            report['private_pledge_diagnostics'] = required(config, '/sbin/dmesg | tail -40').decode()
            binaries = ['/usr/bin/cc', '/sbin/sysctl', '/sbin/ifconfig', '/usr/bin/netstat', '/sbin/pfctl', '/usr/sbin/rcctl']
            hashes = required(config, 'sha256 -q ' + ' '.join(binaries)).decode().splitlines()
            if len(hashes) != len(binaries) or any(len(value) != 64 or any(char not in '0123456789abcdef' for char in value) for value in hashes):
                raise ValueError('malformed native executable hashes')
            report['guest_command_sha256'] = dict(zip(binaries, hashes, strict=True))
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            failure_path.write_text(json.dumps({'phase': phase, 'exception': type(error).__name__,
                                           'source_revision': report['source_revision'],
                                           'last_command': LAST_COMMAND}, indent=2) + '\n')
            raise
        finally:
            stop(process)
            verify(image, PIN['qcow2_sha256'])
    report['vm_teardown'] = True
    report['baseline_unchanged'] = True
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    print('Private research receipt saved after VM teardown and baseline verification.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--cache-from', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        run(args.cache_from)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native research failed; no completed receipt published and no raw credentials printed.')
