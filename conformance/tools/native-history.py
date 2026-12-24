#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Owned private-jail counter failures and independent history composition."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent, ROOT.parent / 'console'
READ = None
REPORT = ROOT / '.tools/native-history-report.json'
FAILURE = ROOT / '.tools/native-history-failure.json'
CHECKS = ['history-initial-denial-missing-not-zero',
          'history-native-baseline-and-continuous-kernel-brackets',
          'history-timeout-gap-retained-facts-and-pinned-views',
          'history-partial-gap-retained-facts-and-pinned-views',
          'history-denied-gap-retained-facts-and-pinned-views',
          'history-stdout-limit-gap-retained-facts-and-pinned-views',
          'history-stderr-limit-gap-retained-facts-and-pinned-views',
          'history-nonzero-gap-retained-facts-and-pinned-views',
          'history-native-recovery-baseline-then-continuous-without-gap-bridge',
          'history-concurrent-pinned-reads-refresh-single-active-native-collection',
          'history-concurrent-timeout-gap-cleanup-and-native-recovery',
          'history-owned-core-pause-native-timing-gap-and-pinned-views',
          'history-timing-recovery-continuous-deltas-without-gap-bridge',
          'history-identity-denied-native-counters-retained-inventory-no-slope',
          'history-identity-repeated-denial-preserves-null-clues-and-pinned-views',
          'history-identity-recovery-baseline-then-continuous-without-gap-bridge',
          'history-native-mtu-change-exact-first-identity-gap',
          'history-native-changed-mtu-continuous-deltas-and-pinned-views',
          'history-native-mtu-restoration-gap-and-continuous-resumption',
          'history-native-flags-change-exact-first-identity-gap',
          'history-native-changed-flags-continuous-deltas-and-pinned-views',
          'history-native-flags-restoration-gap-and-continuous-resumption',
          'history-native-backward-clock-first-gap-and-future-frame-exclusion',
          'history-native-backward-clock-continuous-with-pinned-original-views',
          'history-native-clock-restoration-gap-and-original-frame-reappearance',
          'history-native-restored-clock-continuous-without-gap-bridge',
          'history-sustained-pinned-reads-refresh-and-cleanup',
          'history-initial-identity-denial-first-native-counter-publication',
          'history-initial-identity-repeated-denial-no-inherited-inventory',
          'history-initial-identity-first-recovery-baseline-and-continuous',
          'history-native-created-interface-first-zero-baseline',
          'history-native-disappearance-exact-first-missing-gap',
          'history-native-repeated-absence-null-facts-and-pinned-views',
          'history-native-recreation-baseline-and-continuous-zero-without-gap-bridge',
          'history-owned-product-and-listener-shutdown']
FLAGS = ('history_clock_fixture_refusals', 'history_clock_restored', 'independent_history_checks_passed', 'history_fixture_prepared_before_baseline', 'history_fixture_preflight_passed', 'history_fixture_restored', 'history_mtu_fixture_refusals', 'history_loopback_restored', 'history_recreation_fixture_refusals', 'history_recreation_restored', 'history_interfaces_restored', 'history_flags_fixture_refusals', 'history_flags_oracle_refusals', 'history_flags_restored', 'history_output_fixture_preflight', 'history_counter_ledger_preflight', 'history_counter_ledger_restored')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def valid_probe(exit_code, output):
    if type(exit_code) is not int or exit_code != 0 or len(output) > 8192:
        return False
    try:
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError('duplicate receipt field')
                value[key] = item
            return value
        v = json.loads(output, object_pairs_hook=unique)
        return (isinstance(v, dict) and set(v) == {'version', 'kind', 'profile', 'passed'} and
                type(v['version']) is int and v['version'] == 1 and
                v['kind'] == 'independent-history-failure-timing-identity-recreation-flags-command-failures-pressure-and-clock-composition-not-full-m1-acceptance' and
                v['profile'] == 'openbsd-7.9-amd64' and v['passed'] == CHECKS)
    except (ValueError, TypeError):
        return False


def flags_preflight(output):
    if len(output) > 128:
        return False
    frame = output.split(b'\n')
    return (len(frame) == 4 and frame[0] == b'ARXWALL-FLAGS-2' and
            frame[1] == b'32841' and frame[3] == b'' and
            re.fullmatch(rb'0|[1-9][0-9]{0,4}', frame[2]) is not None and
            int(frame[2]) <= 65535)


def output_preflight(mode, rc, stdout, stderr):
    """Only fixed emission counts are exported; native prefixes stay private."""
    size = 8 << 20
    payload = b'x' * size
    if mode == 'stdout-limit':
        return (rc == 0 and size < len(stdout) <= size + (4 << 20) and
                stdout[:-size].endswith(b'\n') and stdout[-size:] == payload and not stderr)
    if mode == 'stderr-limit':
        return rc == 0 and 0 < len(stdout) <= 4 << 20 and stdout.endswith(b'\n') and stderr == payload
    if mode == 'nonzero':
        return rc == 42 and 0 < len(stdout) <= 4 << 20 and stdout.endswith(b'\n') and not stderr
    return False


def qualified(report):
    try:
        p = report['probes']['independent-history-composition']
        denial = report['probes']['history-controller-unprivileged-refusal']
        before, after = report['history_loopback_before_sha256'], report['history_loopback_after_sha256']
        interfaces_before, interfaces_after = report['history_interfaces_before_sha256'], report['history_interfaces_after_sha256']
        return (isinstance(interfaces_before, str) and isinstance(interfaces_after, str) and re.fullmatch('[a-f0-9]{64}', interfaces_before) is not None and interfaces_before == interfaces_after and isinstance(before, str) and isinstance(after, str) and re.fullmatch('[a-f0-9]{64}', before) is not None and before == after and report.get('working_tree_dirty') is False and READ.qualified(report) and all(report.get(k) is True for k in FLAGS) and
                denial['refused'] is True and type(denial['exit']) is int and denial['exit'] == 1 and p['stderr'] == '' and
                valid_probe(p['exit'], p['stdout'].encode()))
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def experiment_type():
    class HistoryExperiment(READ.ReadExperiment):
        def prepare(self, config, report):
            vm = READ.STARTUP.VM
            vm.required(config, 'install -d -m 755 /home/arxwall-conformance')
            source = ROOT / 'tools/native-history/netstat-fixture.c'
            destination = '/home/arxwall-conformance/netstat-fixture.c'
            vm.required(config, 'cat > ' + destination, source.read_bytes())
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(source):
                raise ValueError('history fixture source integrity failure')
            vm.required(config, '''set -eu
cd /home/arxwall-conformance
cc -Wall -Wextra -Werror -O2 -static -o netstat-fixture netstat-fixture.c
chmod 555 netstat-fixture
test ! -e /arxwall-history-jail
install -d -m 755 /arxwall-history-jail /arxwall-history-jail/bin /arxwall-history-jail/sbin /arxwall-history-jail/dev /arxwall-history-jail/etc /arxwall-history-jail/usr/bin /arxwall-history-jail/usr/lib /arxwall-history-jail/usr/libexec
install -d -o 32767 -g 32767 -m 700 /arxwall-history-jail/state
cp /bin/ps /arxwall-history-jail/bin/
cp /etc/resolv.conf /etc/hosts /etc/services /arxwall-history-jail/etc/
chmod 444 /arxwall-history-jail/etc/*
cp /sbin/sysctl /sbin/ifconfig /arxwall-history-jail/sbin/
cp /usr/bin/netstat /arxwall-history-jail/usr/bin/netstat.real
cp netstat-fixture /arxwall-history-jail/usr/bin/netstat
cp /usr/libexec/ld.so /arxwall-history-jail/usr/libexec/
cp /usr/lib/*.so.* /arxwall-history-jail/usr/lib/
chmod 555 /arxwall-history-jail/bin/* /arxwall-history-jail/sbin/* /arxwall-history-jail/usr/bin/*
printf 'native\\n' > /arxwall-history-jail/fixture-mode
chmod 644 /arxwall-history-jail/fixture-mode
: > /arxwall-history-jail/counter-attempts
chown 32767:32767 /arxwall-history-jail/counter-attempts
chmod 600 /arxwall-history-jail/counter-attempts
./netstat-fixture prepare
''', timeout=120)
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/netstat-fixture preflight-ifconfig', timeout=30)
            native_read = rc == 0 and bool(out) and not err
            denied_rc, denied_out, denied_err = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/netstat-fixture preflight-ifconfig'", timeout=30)
            denied = denied_rc == 80 and not denied_out and not denied_err
            arg_rc, arg_out, arg_err = vm.remote(config, '/home/arxwall-conformance/netstat-fixture unexpected', timeout=30)
            arguments = arg_rc == 71 and not arg_out and not arg_err
            preflight = native_read and denied and arguments
            report['history_fixture_preflight'] = {'native_read_passed': native_read, 'unprivileged_refused': denied, 'arguments_refused': arguments}
            report['history_fixture_preflight_passed'] = preflight
            print('Independent history fixture preflight: ' + str(preflight), flush=True)
            if not preflight:
                (ROOT / '.tools/history-fixture-preflight-private.json').write_text(json.dumps({'exit': rc, 'stderr': err.decode(), 'output_present': bool(out)}) + '\n')
                raise ValueError('private history base-read preflight failed')
            # Confirm actual fixed native-prefix emissions before product builds.
            # Retain only booleans, never the captured native inventory/payload.
            output_checks = []
            try:
                for mode in ('stdout-limit', 'stderr-limit', 'nonzero'):
                    vm.required(config, "printf '" + mode + "\\n' > /arxwall-history-jail/fixture-mode")
                    code, stdout, stderr = vm.remote(config, '/home/arxwall-conformance/netstat-fixture preflight-netstat', timeout=30)
                    output_checks.append(output_preflight(mode, code, stdout, stderr))
                code, stdout, stderr = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/netstat-fixture preflight-netstat'", timeout=30)
                output_checks.append(code == 80 and not stdout and not stderr)
                code, stdout, stderr = vm.remote(config, '/home/arxwall-conformance/netstat-fixture preflight-netstat lo0', timeout=30)
                output_checks.append(code == 71 and not stdout and not stderr)
            finally:
                vm.required(config, "printf 'native\\n' > /arxwall-history-jail/fixture-mode")
            report['history_output_fixture_preflight'] = all(output_checks) and len(output_checks) == 5
            if not report['history_output_fixture_preflight']:
                raise ValueError('fixed command failure emission or authority preflight failed')
            ledger_checks = [vm.required(config, 'cat /arxwall-history-jail/counter-attempts') == b'CCC']
            try:
                vm.required(config, 'chmod 400 /arxwall-history-jail/counter-attempts')
                code, stdout, stderr = vm.remote(config, '/home/arxwall-conformance/netstat-fixture preflight-netstat', timeout=30)
                ledger_checks.append(code == 83 and not stdout and not stderr)
                vm.required(config, 'chmod 600 /arxwall-history-jail/counter-attempts; ln /arxwall-history-jail/counter-attempts /arxwall-history-jail/counter-attempts.link')
                code, stdout, stderr = vm.remote(config, '/home/arxwall-conformance/netstat-fixture preflight-netstat', timeout=30)
                ledger_checks.append(code == 83 and not stdout and not stderr)
                ledger_checks.append(vm.required(config, 'cat /arxwall-history-jail/counter-attempts') == b'CCC')
            finally:
                vm.required(config, 'rm -f /arxwall-history-jail/counter-attempts.link; chmod 600 /arxwall-history-jail/counter-attempts; : > /arxwall-history-jail/counter-attempts')
            report['history_counter_ledger_preflight'] = all(ledger_checks) and len(ledger_checks) == 4
            if not report['history_counter_ledger_preflight']:
                raise ValueError('counter ledger fixed event or authority preflight failed')
            source = ROOT / 'tools/native-history/mtu-fixture.c'
            destination = '/home/arxwall-conformance/mtu-fixture.c'
            vm.required(config, 'cat > ' + destination, source.read_bytes())
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(source):
                raise ValueError('MTU fixture source integrity failure')
            vm.required(config, 'cd /home/arxwall-conformance && cc -Wall -Wextra -Werror -O2 -static -o mtu-fixture mtu-fixture.c && chmod 555 mtu-fixture')
            probes = []
            for invocation, expected in [('/home/arxwall-conformance/mtu-fixture preflight', 0),
                                         ("su -m nobody -c '/home/arxwall-conformance/mtu-fixture change'", 1),
                                         ('/home/arxwall-conformance/mtu-fixture unexpected', 1),
                                         ('/home/arxwall-conformance/mtu-fixture change lo0', 1)]:
                rc, out, err = vm.remote(config, invocation, timeout=30)
                probes.append(rc == expected and not out and not err)
            report['history_mtu_fixture_refusals'] = all(probes)
            if not all(probes):
                raise ValueError('MTU fixed-profile preflight or authority refusal failed')
            for name in ('flags-fixture', 'flags-oracle'):
                source = ROOT / ('tools/native-history/' + name + '.c')
                destination = '/home/arxwall-conformance/' + name + '.c'
                vm.required(config, 'cat > ' + destination, source.read_bytes())
                if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(source):
                    raise ValueError('flags native source integrity failure')
                vm.required(config, 'cd /home/arxwall-conformance && cc -Wall -Wextra -Werror -O2 -static -o ' + name + ' ' + name + '.c && chmod 555 ' + name)
            probes = []
            for invocation, expected in [('/home/arxwall-conformance/flags-fixture preflight', 0),
                                         ("su -m nobody -c '/home/arxwall-conformance/flags-fixture change'", 1),
                                         ('/home/arxwall-conformance/flags-fixture unexpected', 1),
                                         ('/home/arxwall-conformance/flags-fixture change lo0', 1)]:
                rc, out, err = vm.remote(config, invocation, timeout=30)
                probes.append(rc == expected and not out and not err)
            report['history_flags_fixture_refusals'] = all(probes)
            oracle_probes = []
            for invocation in ['/home/arxwall-conformance/flags-oracle',
                               "su -m nobody -c '/home/arxwall-conformance/flags-oracle lo0'"]:
                rc, out, err = vm.remote(config, invocation, timeout=30)
                oracle_probes.append(rc == 1 and not out and not err)
            rc, out, err = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/flags-oracle'", timeout=30)
            oracle_probes.append(rc == 0 and flags_preflight(out) and not err)
            report['history_flags_oracle_refusals'] = all(oracle_probes)
            if not all(probes) or not all(oracle_probes):
                raise ValueError('flags native profile, authority or oracle preflight failed')
            # Export only the hash of the private complete native configuration.
            report['history_loopback_before_sha256'] = hashlib.sha256(vm.required(config, '/sbin/ifconfig lo0')).hexdigest()
            report['history_interfaces_before_sha256'] = hashlib.sha256(vm.required(config, '/sbin/ifconfig -A')).hexdigest()
            source = ROOT / 'tools/native-history/recreation-fixture.c'
            destination = '/home/arxwall-conformance/recreation-fixture.c'
            vm.required(config, 'cat > ' + destination, source.read_bytes())
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(source):
                raise ValueError('recreation fixture source integrity failure')
            vm.required(config, 'cd /home/arxwall-conformance && cc -Wall -Wextra -Werror -O2 -static -o recreation-fixture recreation-fixture.c && chmod 555 recreation-fixture')
            probes = []
            for invocation, expected in [('/home/arxwall-conformance/recreation-fixture preflight', 0),
                                         ("su -m nobody -c '/home/arxwall-conformance/recreation-fixture create'", 1),
                                         ('/home/arxwall-conformance/recreation-fixture unexpected', 1),
                                         ('/home/arxwall-conformance/recreation-fixture create lo1', 1),
                                         ('/home/arxwall-conformance/recreation-fixture destroy', 1),
                                         ('/home/arxwall-conformance/recreation-fixture create', 0),
                                         ('/home/arxwall-conformance/recreation-fixture create', 1),
                                         ('/home/arxwall-conformance/recreation-fixture preflight', 1)]:
                rc, out, err = vm.remote(config, invocation, timeout=30)
                probes.append(rc == expected and not out and not err)
            # Refuse substituted ownership and unsafe permissions, then restore
            # the private marker and remove only the interface this fixture owns.
            vm.required(config, 'set -eu; cp -p /home/arxwall-conformance/recreation-owned /home/arxwall-conformance/recreation-owned.saved; dd if=/dev/zero of=/home/arxwall-conformance/recreation-owned bs=4 count=1 2>/dev/null')
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/recreation-fixture destroy', timeout=30)
            probes.append(rc == 1 and not out and not err)
            vm.required(config, 'set -eu; cp -p /home/arxwall-conformance/recreation-owned.saved /home/arxwall-conformance/recreation-owned; chmod 400 /home/arxwall-conformance/recreation-owned')
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/recreation-fixture destroy', timeout=30)
            probes.append(rc == 1 and not out and not err)
            vm.required(config, 'chmod 600 /home/arxwall-conformance/recreation-owned')
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/recreation-fixture cleanup', timeout=30)
            probes.append(rc == 0 and not out and not err)
            vm.required(config, 'rm /home/arxwall-conformance/recreation-owned.saved')
            report['history_recreation_fixture_refusals'] = all(probes)
            if not all(probes) or report['history_interfaces_before_sha256'] != hashlib.sha256(vm.required(config, '/sbin/ifconfig -A')).hexdigest():
                raise ValueError('recreation authority or preflight restoration failed')
            source = ROOT / 'tools/native-history/clock-fixture.c'
            destination = '/home/arxwall-conformance/clock-fixture.c'
            vm.required(config, 'cat > ' + destination, source.read_bytes())
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != READ.digest(source):
                raise ValueError('clock fixture source integrity failure')
            vm.required(config, 'cd /home/arxwall-conformance && cc -Wall -Wextra -Werror -O2 -static -o clock-fixture clock-fixture.c && chmod 555 clock-fixture')
            probes = []
            for invocation, expected in [('/home/arxwall-conformance/clock-fixture preflight', 0),
                                         ("su -m nobody -c '/home/arxwall-conformance/clock-fixture change'", 1),
                                         ('/home/arxwall-conformance/clock-fixture unexpected', 1),
                                         ('/home/arxwall-conformance/clock-fixture change 600', 1),
                                         ('/home/arxwall-conformance/clock-fixture verify', 1)]:
                rc, out, err = vm.remote(config, invocation, timeout=30)
                probes.append(rc == expected and not out and not err)
            # Invalid marker controls reject before any clock write.
            vm.required(config, 'umask 077; : > /home/arxwall-conformance/clock-owned')
            for mode in ('600', '644'):
                vm.required(config, 'chmod ' + mode + ' /home/arxwall-conformance/clock-owned')
                rc, out, err = vm.remote(config, '/home/arxwall-conformance/clock-fixture restore', timeout=30)
                probes.append(rc == 1 and not out and not err)
            vm.required(config, 'rm /home/arxwall-conformance/clock-owned')
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/clock-fixture preflight', timeout=30)
            probes.append(rc == 0 and not out and not err)
            report['history_clock_fixture_refusals'] = all(probes) and len(probes) == 8
            if not report['history_clock_fixture_refusals']:
                raise ValueError('clock fixed-profile preflight or authority refusal failed')
            super().prepare(config, report)
            binary = ROOT / '.tools/build/arxwall-history-check-openbsd-amd64'
            destination = '/home/arxwall-conformance/arxwall-history-check'
            vm.required(config, 'cat > ' + destination, binary.read_bytes(), timeout=180)
            expected = READ.digest(binary)
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != expected:
                raise ValueError('history checker integrity failure')
            report['conformance_binary_sha256']['arxwall-history-check'] = expected
            vm.required(config, '''set -eu
chmod 555 /home/arxwall-conformance/arxwall-history-check
cp /home/arxwall-startup/arxwall-core /arxwall-history-jail/core
chmod 555 /arxwall-history-jail/core
''')
            report['history_fixture_prepared_before_baseline'] = True
            # Freeze every copied executable/library, plus the untouched host netstat.
            paths = vm.required(config, "find /arxwall-history-jail -type f ! -name fixture-mode | sort").decode().splitlines()
            paths += ['/bin/ps', '/sbin/ifconfig', '/usr/bin/netstat', '/etc/resolv.conf', '/etc/hosts', '/etc/services', '/home/arxwall-conformance/netstat-fixture', '/home/arxwall-conformance/mtu-fixture', '/home/arxwall-conformance/recreation-fixture', '/home/arxwall-conformance/flags-fixture', '/home/arxwall-conformance/flags-oracle', '/home/arxwall-conformance/clock-fixture']
            hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
            if len(hashes) != len(paths) or any(not re.fullmatch('[a-f0-9]{64}', h) for h in hashes):
                raise ValueError('native history fingerprint failure')
            report['history_native_sha256'] = dict(zip(paths, hashes, strict=True))
            report['kind'] = 'independent-native-history-failure-timing-identity-recreation-flags-command-failures-pressure-and-clock-composition-not-full-m1-acceptance'
            vm.SNAPSHOTS = dict(vm.SNAPSHOTS, services='/bin/ps -A -o ucomm= | /usr/bin/sort -u')
            if READ.candidate_inputs() != self.selected:
                raise ValueError('candidate source changed during history preparation')

        def probe(self, config, report):
            super().probe(config, report)
            vm = READ.STARTUP.VM
            invocation = ('/home/arxwall-conformance/arxwall-history-check --disposable '
                          '--core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl '
                          '--console /home/arxwall-conformance/arxwall-console')
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=60)
            refused = rc == 1 and not out and err.strip() == b'explicit root disposable history candidates required'
            report['probes']['history-controller-unprivileged-refusal'] = {'exit': rc, 'refused': refused}
            rc, out, err = vm.remote(config, 'ulimit -c 0; ' + invocation, timeout=600)
            passed = valid_probe(rc, out) and not err
            report['probes']['independent-history-composition'] = {'exit': rc, 'passed': passed, 'stdout': out.decode(), 'stderr': err.decode()}
            report['independent_history_checks_passed'] = refused and passed
            print('Independent native history failures: ' + str(passed), flush=True)
            clock_rc, clock_out, clock_err = vm.remote(config, '/home/arxwall-conformance/clock-fixture restore', timeout=30)
            verify_rc, verify_out, verify_err = vm.remote(config, '/home/arxwall-conformance/clock-fixture verify', timeout=30)
            report['history_clock_restored'] = (clock_rc == 0 and not clock_out and not clock_err and
                                                verify_rc == 0 and not verify_out and not verify_err)
            if report['history_clock_restored']:
                vm.required(config, 'rm /home/arxwall-conformance/clock-restored')
                reset_rc, reset_out, reset_err = vm.remote(config, '/home/arxwall-conformance/clock-fixture preflight', timeout=30)
                report['history_clock_restored'] = reset_rc == 0 and not reset_out and not reset_err
            restore_rc, restore_out, restore_err = vm.remote(config, '/home/arxwall-conformance/mtu-fixture restore', timeout=30)
            flags_rc, flags_out, flags_err = vm.remote(config, '/home/arxwall-conformance/flags-fixture restore', timeout=30)
            report['history_flags_restored'] = flags_rc == 0 and not flags_out and not flags_err
            cleanup_rc, cleanup_out, cleanup_err = vm.remote(config, '/home/arxwall-conformance/recreation-fixture cleanup', timeout=30)
            rc, out, err = vm.remote(config, '/home/arxwall-conformance/recreation-fixture preflight', timeout=30)
            report['history_recreation_restored'] = cleanup_rc == 0 and not cleanup_out and not cleanup_err and rc == 0 and not out and not err
            report['history_interfaces_after_sha256'] = hashlib.sha256(vm.required(config, '/sbin/ifconfig -A')).hexdigest()
            report['history_interfaces_restored'] = report['history_interfaces_before_sha256'] == report['history_interfaces_after_sha256']
            vm.required(config, ': > /arxwall-history-jail/counter-attempts')
            code, stdout, stderr = vm.remote(config, 'test "$(stat -f %u:%g:%Lp:%l:%z /arxwall-history-jail/counter-attempts)" = 32767:32767:600:1:0 && test ! -e /arxwall-history-jail/counter-attempts.link', timeout=30)
            report['history_counter_ledger_restored'] = code == 0 and not stdout and not stderr
            paths = list(report['history_native_sha256'])
            hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
            restored = dict(zip(paths, hashes, strict=True)) == report['history_native_sha256']
            rc, out, err = vm.remote(config, "test ! -e /arxwall-history-jail/state/management.token && test ! -e /arxwall-history-jail/initial-state && test \"$(cat /arxwall-history-jail/fixture-mode)\" = native && test \"$(stat -f %Lp /arxwall-history-jail/usr/bin/netstat)\" = 555 && test \"$(stat -f %Lp /arxwall-history-jail/sbin/ifconfig)\" = 555")
            report['history_fixture_restored'] = restored and rc == 0 and not out and not err
            report['history_loopback_after_sha256'] = hashlib.sha256(vm.required(config, '/sbin/ifconfig lo0')).hexdigest()
            report['history_loopback_restored'] = (restore_rc == 0 and not restore_out and not restore_err and report['history_loopback_before_sha256'] == report['history_loopback_after_sha256'])
    return HistoryExperiment


if __name__ == '__main__':
    os.umask(0o077)
    try:
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        READ = load('independent_read', ROOT / 'tools/native-read.py')
        READ.STARTUP = load('startup_fixture', CORE / 'tools/native-startup.py')
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = READ.candidate_inputs()
        env = READ.STARTUP.VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name in ((ROOT, 'arxwall-check'), (ROOT, 'arxwall-pf-check'),
                           (ROOT, 'arxwall-history-check'), (CONSOLE, 'arxwall-console')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                '.tools/build/' + name + '-openbsd-amd64', './cmd/' + name], cwd=root, env=env, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
            '.tools/build/readcheck-openbsd.test', './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        experiment = experiment_type()(READ.STARTUP.BINDING.fetch_go(), selected, revisions)
        READ.STARTUP.VM.run(None, experiment, REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        result['source_inputs_unchanged'] = (READ.candidate_inputs() == selected and
            result.get('source_sha256') == selected['core'] and result.get('candidate_inputs') == selected and
            result.get('candidate_revisions') == revisions)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not qualified(result):
            raise SystemExit('Independent history qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Independent history qualification failed; no raw credentials or inventories printed.')
