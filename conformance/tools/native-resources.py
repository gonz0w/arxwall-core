#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Opt-in measurements of an owned smoke fixture, never hardware qualification."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent / 'arxwall-core', ROOT.parent / 'arxwall-console'
READ = None  # Isolated CI imports require no sibling repositories.
REPORT = ROOT / '.tools/native-resources-report.json'
FAILURE = ROOT / '.tools/native-resources-failure.json'
KIND = 'independent-pf-reaped-child-resource-pilot-not-small-stress-hardware-or-full-m1-acceptance'
CHECKS = ['resource-pilot-ten-reader-full-and-fragment-cached-pages',
          'resource-pilot-owned-warm-rss-and-five-minute-process-and-reaped-child-cpu',
          'resource-pilot-periodic-collection-and-native-public-recovery']
CHILD_CHECKS = ['same-parent-lifetime', 'live-child-cpu-excluded',
                'reaped-child-cpu-matches-wait4', 'child-cpu-getrusage-children-bracket',
                'owned-child-reaped-and-pid-refused']


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate resource evidence field')
        result[key] = value
    return result


def uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def valid_child_calibration(exit_code, output, diagnostic):
    if type(exit_code) is not int or exit_code != 0 or diagnostic:
        return False
    try:
        v = READ.resource_json(output)
        if (not isinstance(v, dict) or set(v) != {'version', 'kind', 'checks', 'child_cpu_us',
                'live_child_delta_us', 'wait4_cpu_us', 'reaped_child_delta_us', 'cpu_bracket', 'sample'} or
                type(v['version']) is not int or v['version'] != 1 or
                v['kind'] != 'independent-native-reaped-child-calibration' or v['checks'] != CHILD_CHECKS or
                any(not uint(v[k], (2**32)*1000000-1) for k in
                    ('child_cpu_us', 'live_child_delta_us', 'wait4_cpu_us', 'reaped_child_delta_us')) or
                v['child_cpu_us'] < 100000 or v['live_child_delta_us'] != 0 or
                v['wait4_cpu_us'] < v['child_cpu_us'] or v['reaped_child_delta_us'] != v['wait4_cpu_us']):
            return False
        sample = v['sample']
        if (not isinstance(sample, dict) or type(sample.get('version')) is not int or sample['version'] != 2 or
                sample.get('kind') != 'independent-native-process-and-reaped-child-resources' or
                not uint(sample.get('reaped_child_cpu_us'), (2**32)*1000000-1) or
                sample['reaped_child_cpu_us'] != v['reaped_child_delta_us']):
            return False
        base = {k: n for k, n in sample.items() if k != 'reaped_child_cpu_us'}
        base.update(version=1, kind='independent-native-process-resources')
        bracket = v['cpu_bracket']
        return (READ.valid_resource_frame(base) and base['ids'] == [0]*6 and
                isinstance(bracket, list) and len(bracket) == 3 and all(uint(n, (2**32)*1000000-1) for n in bracket) and
                bracket[0] <= bracket[1] <= bracket[2] and bracket[1] == sample['reaped_child_cpu_us'])
    except (ValueError, TypeError, KeyError):
        return False


def prepare_child_meter(vm, config, report):
    binary = '/home/arxwall-conformance/resource-meter'
    rc, out, err = vm.remote(config, binary + ' child-selftest', timeout=15)
    passed = valid_child_calibration(rc, out, err)
    report['probes']['resource-child-calibration'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
    report['resource_child_calibration_passed'] = passed
    if not passed:
        raise ValueError('native reaped-child calibration failed')
    v = READ.resource_json(out)
    report['resource_child_calibration'] = {k: n for k, n in v.items() if k != 'sample'}
    checks = []
    for script in ("su -m nobody -c '" + binary + " child-selftest'",
                   "su -m nobody -c '" + binary + " children 1'",
                   binary + ' children 0', binary + ' children 01', binary + ' children unexpected',
                   binary + ' children 1 extra', binary + ' child-selftest extra', binary + ' children'):
        rc, out, err = vm.remote(config, script, timeout=15)
        checks.append(type(rc) is int and rc == 1 and not out and not err)
    report['resource_child_refusals'] = all(checks)
    if not all(checks):
        raise ValueError('native child meter authority/argument refusals failed')
    print('Independent live/reaped-child, wait4/RUSAGE_CHILDREN calibration and eight refusals: True', flush=True)


def valid_measurements(v):
    if not isinstance(v, dict) or set(v) != {'scope', 'readers', 'requests_per_reader_per_kind',
            'warmups_per_reader_per_kind', 'interfaces', 'addresses', 'ipv4_routes', 'ipv6_routes',
            'pages', 'roles', 'combined_warm_rss_bytes', 'combined_cpu_lower_ppm',
            'combined_cpu_upper_ppm', 'combined_accounted_cpu_lower_ppm',
            'combined_accounted_cpu_upper_ppm', 'periodic_generation_advance'}:
        return False
    if (v['scope'] != 'qemu-tcg-smoke-not-declared-small-or-stress' or
            any(type(v[k]) is not int or v[k] != n for k, n in
                [('readers', 10), ('requests_per_reader_per_kind', 20), ('warmups_per_reader_per_kind', 1)]) or
            not uint(v['interfaces'], 500) or v['interfaces'] == 0 or
            any(not uint(v[k], 4096) for k in ('addresses', 'ipv4_routes', 'ipv6_routes')) or
            not uint(v['periodic_generation_advance'], 100) or v['periodic_generation_advance'] < 20 or
            not isinstance(v['pages'], list) or len(v['pages']) != 2 or
            not isinstance(v['roles'], list) or len(v['roles']) != 3):
        return False
    for kind, page in zip(('full', 'fragment'), v['pages'], strict=True):
        if (not isinstance(page, dict) or set(page) != {'kind', 'samples', 'minimum_ns', 'p50_ns',
                'p95_ns', 'maximum_ns', 'elapsed_ns', 'durations_ns'} or page['kind'] != kind or
                type(page['samples']) is not int or page['samples'] != 200 or
                not uint(page['elapsed_ns'], 180000000000) or page['elapsed_ns'] == 0 or
                not isinstance(page['durations_ns'], list) or len(page['durations_ns']) != 200 or
                any(not uint(d, page['elapsed_ns']) or d == 0 for d in page['durations_ns'])):
            return False
        ordered = sorted(page['durations_ns'])
        if any(type(page[k]) is not int or page[k] != n for k, n in
                [('minimum_ns', ordered[0]), ('p50_ns', ordered[99]),
                 ('p95_ns', ordered[189]), ('maximum_ns', ordered[-1])]):
            return False
    rss = low = high = accounted_low = accounted_high = 0
    for name, role in zip(('core', 'console', 'pf-helper'), v['roles'], strict=True):
        if (not isinstance(role, dict) or set(role) != {'role', 'warm_rss_bytes', 'user_cpu_us',
                'system_cpu_us', 'cpu_us', 'elapsed_lower_us', 'elapsed_upper_us',
                'cpu_lower_ppm', 'cpu_upper_ppm', 'reaped_child_cpu_us', 'accounted_cpu_us',
                'accounted_cpu_lower_ppm', 'accounted_cpu_upper_ppm'} or role['role'] != name or
                any(not uint(role[k], 3600000000) for k in ('user_cpu_us', 'system_cpu_us', 'cpu_us', 'reaped_child_cpu_us', 'accounted_cpu_us')) or
                role['cpu_us'] != role['user_cpu_us'] + role['system_cpu_us'] or
                role['accounted_cpu_us'] != role['cpu_us'] + role['reaped_child_cpu_us'] or
                not uint(role['warm_rss_bytes'], (2**31-1)*4096) or role['warm_rss_bytes'] == 0 or
                role['warm_rss_bytes'] % 4096 or
                any(not uint(role[k], 360000000) for k in ('elapsed_lower_us', 'elapsed_upper_us')) or
                not 300000000 <= role['elapsed_lower_us'] <= role['elapsed_upper_us']):
            return False
        numerator = role['cpu_us'] * 1000000
        lower = numerator // role['elapsed_upper_us']
        upper = (numerator + role['elapsed_lower_us'] - 1) // role['elapsed_lower_us']
        if (type(role['cpu_lower_ppm']) is not int or role['cpu_lower_ppm'] != lower or
                type(role['cpu_upper_ppm']) is not int or role['cpu_upper_ppm'] != upper):
            return False
        numerator = role['accounted_cpu_us'] * 1000000
        alower = numerator // role['elapsed_upper_us']
        aupper = (numerator + role['elapsed_lower_us'] - 1) // role['elapsed_lower_us']
        if (type(role['accounted_cpu_lower_ppm']) is not int or role['accounted_cpu_lower_ppm'] != alower or
                type(role['accounted_cpu_upper_ppm']) is not int or role['accounted_cpu_upper_ppm'] != aupper):
            return False
        accounted_low += alower
        accounted_high += aupper
        rss += role['warm_rss_bytes']
        low += lower
        high += upper
    return all(type(v[k]) is int and v[k] == n for k, n in
               [('combined_warm_rss_bytes', rss), ('combined_cpu_lower_ppm', low), ('combined_cpu_upper_ppm', high),
                ('combined_accounted_cpu_lower_ppm', accounted_low), ('combined_accounted_cpu_upper_ppm', accounted_high)])


def valid_probe(exit_code, output):
    if type(exit_code) is not int or exit_code != 0 or len(output) > 32768:
        return False
    try:
        v = json.loads(output, object_pairs_hook=unique)
        checks = READ.PF_CHECKS[:-1] + CHECKS + READ.PF_CHECKS[-1:]
        return (isinstance(v, dict) and set(v) == {'version', 'kind', 'profile', 'passed', 'resource_pilot'} and
                type(v['version']) is int and v['version'] == 1 and v['kind'] == KIND and
                v['profile'] == 'openbsd-7.9-amd64' and v['passed'] == checks and
                valid_measurements(v['resource_pilot']))
    except (ValueError, TypeError, KeyError):
        return False


def qualified(report):
    try:
        calibration = report['probes']['resource-child-calibration']
        probe = report['probes']['independent-resource-pilot']
        refusal = report['probes']['resource-controller-unprivileged-refusal']
        return (READ.qualified(report) and report.get('resource_child_calibration_passed') is True and
                report.get('resource_child_refusals') is True and calibration['stderr'] == '' and
                valid_child_calibration(calibration['exit'], calibration['stdout'].encode(), b'') and
                report['resource_child_calibration'] == {k: n for k, n in json.loads(calibration['stdout']).items() if k != 'sample'} and
                report['vm']['acceleration'] == 'TCG' and
                type(report['vm']['cpu']) is int and report['vm']['cpu'] == 4 and
                type(report['vm']['memory_mib']) is int and report['vm']['memory_mib'] == 4096 and
                report.get('working_tree_dirty') is False and report.get('independent_resource_pilot_passed') is True and
                refusal['refused'] is True and type(refusal['exit']) is int and refusal['exit'] == 1 and
                probe['stderr'] == '' and valid_probe(probe['exit'], probe['stdout'].encode()) and
                report['resource_pilot'] == json.loads(probe['stdout'])['resource_pilot'])
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def experiment_type():
    class ResourceExperiment(READ.ReadExperiment):
        def prepare_resource_meter(self, vm, config, report):
            super().prepare_resource_meter(vm, config, report)
            prepare_child_meter(vm, config, report)

        def prepare(self, config, report):
            super().prepare(config, report)
            if report['vm']['acceleration'] != 'TCG' or report['vm']['cpu'] != 4 or report['vm']['memory_mib'] != 4096:
                raise ValueError('unreviewed resource smoke profile')
            report['kind'] = 'independent-native-reaped-child-resource-pilot-not-small-stress-hardware-or-full-m1-acceptance'

        def probe(self, config, report):
            super().probe(config, report)
            vm = READ.STARTUP.VM
            invocation = ('/home/arxwall-conformance/arxwall-pf-check --disposable --resource-pilot '
                          '--core /home/arxwall-startup/arxwall-core --control /home/arxwall-startup/arxwallctl '
                          '--console /home/arxwall-conformance/arxwall-console --launcher /home/arxwall-helper/launcher')
            rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=60)
            refused = rc == 1 and not out and err.strip() == b'explicit root disposable PF candidates required'
            report['probes']['resource-controller-unprivileged-refusal'] = {'exit': rc, 'refused': refused}
            print('Reaped-child resource pilot: ten readers then five-minute idle interval', flush=True)
            rc, out, err = vm.remote(config, 'ulimit -c 0; ' + invocation, timeout=960)
            passed = valid_probe(rc, out) and not err
            report['probes']['independent-resource-pilot'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'passed': passed}
            report['independent_resource_pilot_passed'] = refused and passed
            if passed:
                report['resource_pilot'] = json.loads(out)['resource_pilot']
            print('Independent resource pilot: ' + str(passed), flush=True)
    return ResourceExperiment


if __name__ == '__main__':
    os.umask(0o077)
    try:
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        READ = load('resource_read', ROOT / 'tools/native-read.py')
        READ.STARTUP = load('resource_startup', CORE / 'tools/native-startup.py')
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = READ.candidate_inputs()
        env = READ.STARTUP.VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name in ((ROOT, 'arxwall-check'), (ROOT, 'arxwall-pf-check'), (CONSOLE, 'arxwall-console')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                '.tools/build/' + name + '-openbsd-amd64', './cmd/' + name], cwd=root, env=env, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
            '.tools/build/readcheck-openbsd.test', './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        READ.STARTUP.VM.run(None, experiment_type()(READ.STARTUP.BINDING.fetch_go(), selected, revisions), REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        result['source_inputs_unchanged'] = (READ.candidate_inputs() == selected and
            result.get('source_sha256') == selected['core'] and result.get('candidate_inputs') == selected and
            result.get('candidate_revisions') == revisions)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not qualified(result):
            raise SystemExit('Resource pilot qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Resource pilot failed; no raw credentials or inventories printed.')
