#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Compose three clean candidates on the existing pinned disposable OpenBSD VM."""
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT.parent
CONSOLE = ROOT.parent / 'console'
STARTUP = None  # Manual infrastructure only; CI imports this file without siblings.
REPORT = ROOT / '.tools/native-read-report.json'
FAILURE = ROOT / '.tools/native-read-failure.json'
CHECKS = ['explicit-bootstrap', 'backend-authority-and-authentication',
          'public-pages-and-cli', 'independent-native-os-and-interface-facts',
          'browser-login-and-selected-facts', 'independent-native-route-api-cli-console-and-pages',
          'independent-native-counter-api-cli-console-and-pages', 'history-selector-boundary',
          'history-public-api-cli-and-cache', 'history-native-counter-page-oracle',
          'history-native-pinned-interval-full-and-fragment',
          'history-synthetic-console-chart-and-table', 'history-window-summary-and-selection',
          'pf-synthetic-console-facts-and-freshness',
          'rules-synthetic-console-pages-and-freshness',
          'csrf-origin-refresh-and-logout',
          'console-restart-invalidates-session', 'core-outage-restart-and-expiry',
          'history-restart-expiry', 'owned-process-and-listener-shutdown']

PF_CHECKS = ['pf-missing-api-cli-console', 'pf-helper-authority-and-request-denial',
             'pf-native-oracle-api-cli-console-and-cache',
             'owned-core-console-pf-resource-meter-identity-and-monotonic-snapshots',
             'pf-helper-wrong-primary-group-peer-denial',
             'pf-helper-wrong-supplementary-group-peer-denial',
             'pf-helper-malformed-request-denial-closure-and-restoration',
             'pf-helper-concurrent-mixed-requests-closure-and-restoration',
             'pf-helper-slow-idle-and-queued-read-closure-and-restoration',
             'pf-successful-selection-ages-stale-with-immutable-facts',
             'pf-helper-repeated-descriptors-cleanup-and-pinned-facts',
             'pf-helper-authorized-idle-deadline-cleanup-and-pinned-facts',
             'pf-helper-kernel-sandbox-and-read-only-capability',
             'pf-helper-accepted-idle-sigkill-no-fact-eof-and-reaping',
             'pf-helper-outage-retains-stale-facts', 'pf-helper-restart-recovers-same-core',
             'pf-restart-expires-selection', 'pf-helper-sustained-mixed-denials-refresh-and-pinned-reads',
             'pf-owned-process-and-listener-shutdown']


def valid_pf_probe(exit_code, output, *, pressure80=False):
    if type(exit_code) is not int or exit_code != 0 or len(output) > 8192:
        return False
    try:
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate PF receipt field')
                result[key] = value
            return result
        result = json.loads(output, object_pairs_hook=unique)
        if pressure80:
            mixed = result.pop('pf_mixed', None) if isinstance(result, dict) else None
            if not (isinstance(mixed, dict) and set(mixed) == {'rounds', 'elapsed_ns', 'max_join_ns'}
                    and all(type(v) is int for v in mixed.values()) and mixed['rounds'] == 30
                    and 60_000_000_000 <= mixed['elapsed_ns'] <= 90_000_000_000
                    and 0 < mixed['max_join_ns'] < 2_000_000_000):
                return False
        return (isinstance(result, dict) and set(result) == {'version', 'kind', 'profile', 'passed'} and
                type(result.get('version')) is int and result['version'] == 1 and
                result.get('kind') == 'independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance' and
                result.get('profile') == ('openbsd-8.0-amd64' if pressure80 else 'openbsd-7.9-amd64') and result.get('passed') == PF_CHECKS)
    except (ValueError, TypeError):
        return False


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs(root, directories, extra):
    files = [root / name for name in extra]
    for name in directories:
        directory = root / name
        if any(path.is_symlink() for path in (directory, *directory.parents)):
            raise ValueError('symlinked candidate directory')
        files += sorted(directory.rglob('*.go'))
    if any(path.is_symlink() or not path.is_file() or
           any(parent.is_symlink() for parent in path.parents) for path in files):
        raise ValueError('invalid candidate source file')
    return {str(path.relative_to(root)): digest(path) for path in files}


def candidate_inputs():
    infrastructure = tuple(str(p.relative_to(CORE)) for p in
                           sorted((CORE / 'tools/native-spike').rglob('*')) if p.is_file())
    return {
        'core': STARTUP.StartupExperiment(None).source_hashes() |
                inputs(CORE, (), infrastructure + ('tools/native-helper/launcher.c', 'tools/native-spike.py',
                    'tools/native-vm.json', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json')),
        'console': inputs(CONSOLE, ('cmd/arxwall-console', 'internal/backend',
                                   'internal/privatefile', 'internal/console', 'internal/command'),
                          ('go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json',
                           'internal/console/assets/console.css', 'internal/console/templates/console.html',
                           'internal/console/templates/gateway.html', 'internal/console/templates/change.html',
                           'internal/console/assets/console.js', 'internal/console/assets/htmx.min.js',
                           'internal/console/assets/traffic.js', 'internal/console/assets/uPlot.iife.min.js',
                           'internal/console/assets/uPlot.min.css', 'third_party/uplot.json', 'third_party/uplot-LICENSE.txt',
                           'third_party/htmx.json', 'third_party/htmx-LICENSE.txt')),
        'conformance': inputs(ROOT, ('cmd/arxwall-check', 'cmd/arxwall-pf-check', 'cmd/arxwall-rule-check', 'cmd/arxwall-service-check', 'cmd/arxwall-history-check', 'internal/readcheck'),
                              ('go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json',
                               'tools/native-read.py', 'tools/native-resources.py', 'tools/native-rules.py', 'tools/native-services.py', 'tools/native-history.py', 'tools/native-history/netstat-fixture.c', 'tools/native-history/mtu-fixture.c', 'tools/native-history/recreation-fixture.c', 'tools/native-history/flags-fixture.c', 'tools/native-history/flags-oracle.c', 'tools/native-history/clock-fixture.c',
                               *tuple(str(p.relative_to(ROOT)) for p in sorted((ROOT / 'tools/tests').glob('test_native_*.py'))),
                               'tools/native-counters/oracle.c', 'tools/native-pf/kernel-oracle.c', 'tools/native-resources/meter.c', 'tools/native-services/fixture.c', 'tools/native-services/ps-fixture.c', 'testdata/management-v1-examples.json', 'testdata/provenance.json',
                               'internal/readcheck/fixtures/history-v1-examples.json',
                               'internal/readcheck/fixtures/management-v1-examples.json',
                               'internal/readcheck/fixtures/provenance.json',
                               'internal/readcheck/fixtures/pf-v1-examples.json',
                               'internal/readcheck/fixtures/pf-rules-v1-examples.json',
                               'internal/readcheck/fixtures/services-v1-examples.json',
                               'internal/readcheck/fixtures/service-checks-v1-examples.json'))}


def valid_route_counts(value):
    return (isinstance(value, list) and len(value) == 2 and
            all(isinstance(row, dict) and set(row) == {'family', 'rows'} and
                type(row['family']) is int and row['family'] == family and
                type(row['rows']) is int and 1 <= row['rows'] <= 4096
                for family, row in zip((4, 6), value, strict=True)))


def valid_probe(exit_code, output, *, pressure80=False):
    if exit_code != 0 or len(output) > 8192:
        return False
    try:
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError('duplicate composition receipt field')
                value[key] = item
            return value
        result = json.loads(output, object_pairs_hook=unique)
        return (isinstance(result, dict) and set(result) == {'version', 'kind', 'profile', 'passed', 'route_counts', 'counter_rows'} and
                type(result.get('version')) is int and result['version'] == 1 and
                result.get('kind') == 'independent-read-composition-not-full-m1-acceptance' and
                result.get('profile') == ('openbsd-8.0-amd64' if pressure80 else 'openbsd-7.9-amd64') and result.get('passed') == CHECKS and
                valid_route_counts(result.get('route_counts')) and
                type(result.get('counter_rows')) is int and 1 <= result['counter_rows'] <= 4096)
    except (ValueError, TypeError):
        return False


def qualified(report, *, pressure80=False):
    try:
        probe = report['probes']['independent-read-composition']
        pf = report['probes']['independent-pf-composition']
        refusal = report['probes']['pf-controller-unprivileged-refusal']
        return (all(report.get(key) is True for key in
                    ('independent_checks_passed', 'independent_components_passed', 'independent_pf_checks_passed', 'observation_snapshot_unchanged',
                     'vm_teardown', 'baseline_unchanged', 'bootstrap_key_rejected', 'source_inputs_unchanged', 'counter_oracle_refusals', 'pf_kernel_oracle_preflight', 'pf_kernel_oracle_refusals', 'resource_meter_selftest', 'resource_meter_owned_check', 'resource_meter_refusals')) and
                type(refusal['exit']) is int and refusal['exit'] == 1 and refusal['refused'] is True and
                pf['stderr'] == '' and valid_pf_probe(pf['exit'], pf['stdout'].encode(), pressure80=pressure80) and
                probe['stderr'] == '' and valid_probe(probe['exit'], probe['stdout'].encode(), pressure80=pressure80) and
                report['route_counts'] == json.loads(probe['stdout'])['route_counts'] and
                type(report['counter_rows']) is int and report['counter_rows'] == json.loads(probe['stdout'])['counter_rows'])
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def prepare_counter_oracle(vm, config, report):
    oracle = ROOT / 'tools/native-counters/oracle.c'
    destination = '/home/arxwall-conformance/counter-oracle.c'
    vm.required(config, 'cat > ' + destination, oracle.read_bytes())
    if vm.required(config, 'sha256 -q ' + destination).decode().strip() != digest(oracle):
        raise ValueError('counter oracle source integrity failure')
    vm.required(config, '/usr/bin/cc -Wall -Wextra -Werror -O2 -o /home/arxwall-conformance/counter-oracle ' + destination)
    vm.required(config, 'chmod 555 /home/arxwall-conformance/counter-oracle')
    report['conformance_binary_sha256']['counter-oracle'] = vm.required(config,
        'sha256 -q /home/arxwall-conformance/counter-oracle').decode().strip()
    counter_paths = ('/usr/bin/cc', '/usr/bin/netstat', '/usr/include/ifaddrs.h', '/usr/include/net/if.h',
                     '/usr/include/net/if_dl.h', '/usr/include/sys/socket.h')
    # Resolve libc's actual version from base rather than guessing a soname.
    libc = vm.required(config, "find /usr/lib -maxdepth 1 -name 'libc.so.*' -type f").decode().splitlines()
    if len(libc) != 1 or not re.fullmatch(r'/usr/lib/libc\.so\.[0-9]+\.[0-9]+', libc[0]):
        raise ValueError('counter oracle base libc fingerprint failure')
    counter_paths = counter_paths + (libc[0],)
    counter_hashes = vm.required(config, 'sha256 -q ' + ' '.join(counter_paths)).decode().splitlines()
    if len(counter_hashes) != len(counter_paths) or any(not re.fullmatch('[a-f0-9]{64}', h) for h in counter_hashes):
        raise ValueError('counter oracle native fingerprint failure')
    report['counter_native_inputs'] = [{'path': p, 'sha256': h} for p, h in zip(counter_paths, counter_hashes, strict=True)]


def counter_oracle_refusals(vm, config, report):
    rc, out, err = vm.remote(config, '/home/arxwall-conformance/counter-oracle', timeout=30)
    root_refusal = rc == 1 and not out and not err
    rc, out, err = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/counter-oracle unexpected'", timeout=30)
    argument_refusal = rc == 1 and not out and not err
    report['counter_oracle_refusals'] = root_refusal and argument_refusal
    print('Independent counter oracle refusals: ' + str(report['counter_oracle_refusals']), flush=True)


def prepare_pf_kernel_oracle(vm, config, report):
    source = ROOT / 'tools/native-pf/kernel-oracle.c'
    destination = '/home/arxwall-conformance/pf-kernel-oracle.c'
    binary = '/home/arxwall-conformance/pf-kernel-oracle'
    vm.required(config, 'cat > ' + destination, source.read_bytes())
    if vm.required(config, 'sha256 -q ' + destination).decode().strip() != digest(source):
        raise ValueError('kernel profile oracle source integrity failure')
    vm.required(config, '/usr/bin/cc -Wall -Wextra -Werror -O2 -o ' + binary + ' ' + destination)
    vm.required(config, 'chmod 555 ' + binary)
    report['conformance_binary_sha256']['pf-kernel-oracle'] = vm.required(config, 'sha256 -q ' + binary).decode().strip()
    rc, out, err = vm.remote(config, binary + ' self', timeout=30)
    report['pf_kernel_oracle_preflight'] = valid_kernel_preflight(rc, out, err)
    if not report['pf_kernel_oracle_preflight']:
        raise ValueError('kernel profile oracle native preflight failed')
    checks = []
    for script in ("su -m nobody -c '" + binary + " self'", binary + ' 0', binary + ' unexpected', binary + ' self extra'):
        rc, out, err = vm.remote(config, script, timeout=30)
        checks.append(type(rc) is int and rc == 1 and out == b'' and err == b'')
    report['pf_kernel_oracle_refusals'] = all(checks)
    if not report['pf_kernel_oracle_refusals']:
        raise ValueError('kernel profile oracle authority/argument refusals failed')
    print('Independent kernel profile oracle preflight and refusals: True', flush=True)


def valid_kernel_preflight(exit_code, output, diagnostic):
    if type(exit_code) is not int or exit_code != 0 or diagnostic or not output or len(output)>2048 or not output.endswith(b'\n'):
        return False
    try:
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate kernel profile field')
                result[key] = value
            return result
        v = json.loads(output, object_pairs_hook=unique)
        keys = {'version','kind','ids','group_count','pledged','promises','unknown_promises','unveil_active','unveil_locked','live'}
        return (isinstance(v, dict) and set(v)==keys and type(v['version']) is int and v['version']==1 and
                v['kind']=='independent-pf-kernel-profile' and isinstance(v['ids'],list) and len(v['ids'])==6 and
                all(type(n) is int and n==0 for n in v['ids']) and type(v['group_count']) is int and 0<=v['group_count']<=16 and
                v['pledged'] is True and isinstance(v['promises'],list) and len(v['promises'])==2 and set(v['promises'])=={'stdio','ps'} and
                v['unknown_promises'] is False and v['unveil_active'] is False and v['unveil_locked'] is True and v['live'] is True)
    except (ValueError, TypeError, KeyError):
        return False


RESOURCE_CHECKS = ['exact-kernel-process-identity', 'rss-native-page-units-and-touch-growth',
                   'process-cpu-includes-live-and-joined-worker', 'cpu-getrusage-self-bracket']


def resource_json(output):
    if not output or len(output)>4096 or not output.endswith(b'\n'):
        raise ValueError('invalid resource frame')
    def unique(pairs):
        result = {}
        for key,value in pairs:
            if key in result:
                raise ValueError('duplicate resource field')
            result[key]=value
        return result
    return json.loads(output,object_pairs_hook=unique)


def valid_resource_frame(value):
    try:
        keys={'version','kind','identity','ids','rss_pages','page_bytes','rss_bytes','user_cpu_us','system_cpu_us','cpu_us','live'}
        integer=lambda n,low,high: type(n) is int and low<=n<=high
        return (isinstance(value,dict) and set(value)==keys and type(value['version']) is int and value['version']==1 and
                value['kind']=='independent-native-process-resources' and value['live'] is True and
                isinstance(value['identity'],list) and len(value['identity'])==2 and
                integer(value['identity'][0],1,2**64-1) and integer(value['identity'][1],0,999999) and
                isinstance(value['ids'],list) and len(value['ids'])==6 and all(integer(n,0,2**32-1) for n in value['ids']) and
                integer(value['rss_pages'],1,2**31-1) and type(value['page_bytes']) is int and value['page_bytes']==4096 and
                integer(value['rss_bytes'],1,2**64-1) and value['rss_bytes']==value['rss_pages']*value['page_bytes'] and
                all(integer(value[k],0,(2**32)*1000000-1) for k in ('user_cpu_us','system_cpu_us')) and
                integer(value['cpu_us'],0,2**64-1) and value['cpu_us']==value['user_cpu_us']+value['system_cpu_us'])
    except (KeyError,TypeError,ValueError):
        return False


def valid_resource_selftest(exit_code,output,diagnostic):
    if type(exit_code) is not int or exit_code!=0 or diagnostic:
        return False
    try:
        v=resource_json(output)
        keys={'version','kind','checks','page_bytes','touched_bytes','rss_growth_bytes','worker_cpu_us','live_process_cpu_growth_us','process_cpu_growth_us','cpu_bracket','sample'}
        return (isinstance(v,dict) and set(v)==keys and type(v['version']) is int and v['version']==1 and
                v['kind']=='independent-native-resource-meter-selftest' and v['checks']==RESOURCE_CHECKS and
                type(v['page_bytes']) is int and v['page_bytes']==4096 and type(v['touched_bytes']) is int and v['touched_bytes']==8*1024*1024 and
                all(type(v[k]) is int and 0<=v[k]<2**64 for k in ('rss_growth_bytes','worker_cpu_us','live_process_cpu_growth_us','process_cpu_growth_us')) and
                v['rss_growth_bytes']>=4*1024*1024 and v['worker_cpu_us']>=100000 and v['live_process_cpu_growth_us']+1000>=v['worker_cpu_us'] and v['process_cpu_growth_us']>=v['live_process_cpu_growth_us'] and
                valid_resource_frame(v['sample']) and v['sample']['ids']==[0]*6 and v['rss_growth_bytes']<=v['sample']['rss_bytes'] and v['process_cpu_growth_us']<=v['sample']['cpu_us'] and
                isinstance(v['cpu_bracket'],list) and len(v['cpu_bracket'])==3 and all(type(n) is int and 0<=n<2**64 for n in v['cpu_bracket']) and
                v['cpu_bracket'][0]<=v['cpu_bracket'][1]<=v['cpu_bracket'][2] and v['cpu_bracket'][1]==v['sample']['cpu_us'])
    except (KeyError,TypeError,ValueError):
        return False


def valid_resource_owned(exit_code,output,diagnostic):
    if type(exit_code) is not int or exit_code!=0 or diagnostic or len(output)>8192 or not output.endswith(b'\n'):
        return False
    try:
        lines=output.splitlines()
        if len(lines)!=5 or lines[3:]!=[b'owned-resource-child-reaped',b'reaped-resource-pid-refused']:
            return False
        before,after=(int(lines[i].strip()) for i in (0,2))
        if any(str(n).encode()!=lines[i].strip() or not 0<n<2**63 for n,i in ((before,0),(after,2))):
            return False
        v=resource_json(lines[1]+b'\n')
        return valid_resource_frame(v) and v['ids']==[0]*6 and min(before,after)*1024<=v['rss_bytes']<=max(before,after)*1024
    except (KeyError,TypeError,ValueError):
        return False


def prepare_resource_meter(vm,config,report):
    source=ROOT/'tools/native-resources/meter.c'
    destination='/home/arxwall-conformance/resource-meter.c'
    binary='/home/arxwall-conformance/resource-meter'
    vm.required(config,'cat > '+destination,source.read_bytes())
    if vm.required(config,'sha256 -q '+destination).decode().strip()!=digest(source):
        raise ValueError('resource meter source integrity failure')
    vm.required(config,'/usr/bin/cc -Wall -Wextra -Werror -O2 -pthread -o '+binary+' '+destination)
    vm.required(config,'chmod 555 '+binary)
    report['conformance_binary_sha256']['resource-meter']=vm.required(config,'sha256 -q '+binary).decode().strip()
    paths=('/usr/include/sys/sysctl.h','/usr/include/sys/proc.h','/usr/include/signal.h','/usr/include/sys/resource.h','/usr/include/pthread.h','/usr/include/time.h','/usr/include/unistd.h','/usr/include/sys/wait.h','/usr/include/poll.h','/usr/include/errno.h')
    pthread=vm.required(config,"find /usr/lib -maxdepth 1 -name 'libpthread.so.*' -type f").decode().splitlines()
    if len(pthread)!=1 or not re.fullmatch(r'/usr/lib/libpthread\.so\.[0-9]+\.[0-9]+',pthread[0]):
        raise ValueError('resource meter pthread fingerprint failure')
    resource_dir=vm.required(config,'/usr/bin/cc -print-resource-dir').decode().strip()
    if not re.fullmatch(r'/usr/lib/clang/[0-9.]+',resource_dir):
        raise ValueError('resource meter compiler-header path failure')
    paths=paths+(resource_dir+'/include/stdatomic.h',pthread[0])
    hashes=vm.required(config,'sha256 -q '+' '.join(paths)).decode().splitlines()
    if len(hashes)!=len(paths) or any(not re.fullmatch('[a-f0-9]{64}',h) for h in hashes):
        raise ValueError('resource meter native fingerprint failure')
    report['resource_native_inputs']=[{'path':p,'sha256':h} for p,h in zip(paths,hashes,strict=True)]
    rc,out,err=vm.remote(config,binary+' selftest',timeout=15)
    report['resource_meter_selftest']=valid_resource_selftest(rc,out,err)
    if not report['resource_meter_selftest']:
        raise ValueError('resource meter native selftest failed')
    # Birth/credential metadata stays private. Controlled CPU/RSS growth is
    # fixture calibration, never a product resource-budget result.
    v=resource_json(out)
    report['resource_meter_calibration']={k:v[k] for k in ('checks','page_bytes','touched_bytes','rss_growth_bytes','worker_cpu_us','live_process_cpu_growth_us','process_cpu_growth_us','cpu_bracket')}
    checks=[]
    for script in ("su -m nobody -c '"+binary+" selftest'",binary+' 0',binary+' 01',binary+' unexpected',binary+' selftest extra'):
        rc,out,err=vm.remote(config,script,timeout=15)
        checks.append(type(rc) is int and rc==1 and out==b'' and err==b'')
    report['resource_meter_refusals']=all(checks)
    rc,out,err=vm.remote(config,'''set -e
umask 077
/bin/sleep 20 &
meter_pid=$!
trap 'kill "$meter_pid" 2>/dev/null || true; wait "$meter_pid" 2>/dev/null || true' EXIT
/bin/sleep 0.1
/bin/ps -p "$meter_pid" -o rss=
/home/arxwall-conformance/resource-meter "$meter_pid"
/bin/ps -p "$meter_pid" -o rss=
kill "$meter_pid"
set +e
wait "$meter_pid" 2>/dev/null
meter_reaped=$?
set -e
trap - EXIT
[ "$meter_reaped" -eq 143 ]
printf 'owned-resource-child-reaped\\n'
set +e
/home/arxwall-conformance/resource-meter "$meter_pid" > /home/arxwall-conformance/resource-reaped.out 2> /home/arxwall-conformance/resource-reaped.err
meter_refused=$?
set -e
[ "$meter_refused" -eq 1 ]
[ ! -s /home/arxwall-conformance/resource-reaped.out ]
[ ! -s /home/arxwall-conformance/resource-reaped.err ]
printf 'reaped-resource-pid-refused\\n'
''',timeout=15)
    report['resource_meter_owned_check']=valid_resource_owned(rc,out,err)
    if not report['resource_meter_owned_check'] or not report['resource_meter_refusals']:
        raise ValueError('resource meter owned/refusal checks failed')
    print('Independent resource meter selftest, owned ps/RSS bracket, reaping and refusals: True',flush=True)


class ReadExperiment:
    def __init__(self, archive, selected, revisions):
        self.archive, self.selected, self.revisions = archive, selected, revisions

    def source_hashes(self):
        if candidate_inputs() != self.selected:
            raise ValueError('candidate source changed after build selection')
        return self.selected['core']

    def prepare_resource_meter(self, vm, config, report):
        prepare_resource_meter(vm, config, report)

    def prepare(self, config, report):
        vm = STARTUP.VM
        vm.required(config, 'install -d -m 755 /home/arxwall-conformance')
        report['conformance_binary_sha256'] = {}
        prepare_counter_oracle(vm, config, report)
        prepare_pf_kernel_oracle(vm, config, report)
        self.prepare_resource_meter(vm,config,report)
        rc, out, err = vm.remote(config, "su -m nobody -c '/home/arxwall-conformance/counter-oracle'", timeout=30)
        preflight = rc == 0 and not err and out.startswith(b'ARXWALL-COUNTERS-1\n') and out.endswith(b'\n')
        report['counter_oracle_preflight'] = preflight
        print('Independent counter oracle preflight: ' + str(preflight), flush=True)
        if not preflight:
            reasons = {2: 'kernel-read-or-allocation', 3: 'link-header-length', 4: 'missing-link-data',
                       5: 'interface-name', 6: 'source-limit', 7: 'link-address-length',
                       8: 'zero-index', 10: 'duplicate-source', 11: 'empty-source', 12: 'output'}
            print('Counter oracle preflight failure: ' + reasons.get(rc, 'execution-or-frame'), flush=True)
        if not preflight:
            raise ValueError('counter oracle native read preflight failed')
        STARTUP.StartupExperiment(self.archive).prepare(config, report)
        if self.source_hashes() != self.selected['core']:
            raise ValueError('candidate source changed during native preparation')
        report['kind'] = 'independent-native-core-cli-console-read-composition-not-m1-acceptance'
        report['candidate_revisions'] = self.revisions
        report['candidate_inputs'] = self.selected
        vm = STARTUP.VM
        vm.required(config, 'install -d -m 755 /home/arxwall-conformance')
        for root, binary, name in (
            (ROOT, '.tools/build/arxwall-check-openbsd-amd64', 'arxwall-check'),
            (CONSOLE, '.tools/build/arxwall-console-openbsd-amd64', 'arxwall-console'),
            (ROOT, '.tools/build/readcheck-openbsd.test', 'readcheck.test'),
            (ROOT, '.tools/build/arxwall-pf-check-openbsd-amd64', 'arxwall-pf-check')):
            path = root / binary
            if path.is_symlink() or not path.is_file():
                raise ValueError('invalid candidate executable')
            destination = '/home/arxwall-conformance/' + name
            vm.required(config, 'cat > ' + destination, path.read_bytes(), timeout=180)
            expected = digest(path)
            if vm.required(config, 'sha256 -q ' + destination).decode().strip() != expected:
                raise ValueError('guest candidate executable integrity failure')
            vm.required(config, 'chmod 555 ' + destination)
            report['conformance_binary_sha256'][name] = expected
        vm.required(config, 'install -d -m 755 /home/arxwall-conformance/src/internal/readcheck /home/arxwall-conformance/src/testdata')
        vector = ROOT / 'testdata/management-v1-examples.json'
        destination = '/home/arxwall-conformance/src/testdata/management-v1-examples.json'
        vm.required(config, 'cat > ' + destination, vector.read_bytes())
        vm.required(config, 'chmod 644 ' + destination)
        if vm.required(config, 'sha256 -q ' + destination).decode().strip() != digest(vector):
            raise ValueError('guest component vector integrity failure')
        launcher = CORE / 'tools/native-helper/launcher.c'
        if launcher.is_symlink() or not launcher.is_file():
            raise ValueError('invalid helper fixture launcher')
        vm.required(config, 'cat > /home/arxwall-startup/src/launcher.c', launcher.read_bytes())
        vm.required(config, '''set -eu
install -d -m 755 /home/arxwall-helper
cd /home/arxwall-startup/src
export PATH=/home/arxwall-startup/go/bin:/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/home/arxwall-startup GOCACHE=/home/arxwall-startup/cache
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
export GOFLAGS=-mod=readonly CGO_ENABLED=1 CC=/usr/bin/cc GOMAXPROCS=4
go test -c -trimpath -buildvcs=false -o /home/arxwall-helper/helper.test ./internal/pfhelper
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/launcher launcher.c
chmod 555 /home/arxwall-helper/helper.test /home/arxwall-helper/launcher
''', timeout=600)
        for name in ('helper.test', 'launcher'):
            report['conformance_binary_sha256'][name] = vm.required(config,
                'sha256 -q /home/arxwall-helper/' + name).decode().strip()
        for name in ('arxwall-check', 'arxwall-console', 'arxwall-pf-check'):
            report[name + '_build_info'] = vm.required(config,
                '/home/arxwall-startup/go/bin/go version -m /home/arxwall-conformance/' + name).decode().splitlines()
        paths = ('/usr/bin/fstat', '/bin/ps', '/bin/sleep', '/usr/include/sys/sysctl.h', '/usr/include/signal.h', '/usr/include/sys/signal.h', '/usr/include/sys/proc.h', '/usr/include/sys/pledge.h', '/sbin/route', '/usr/bin/netstat', '/usr/include/net/route.h', '/usr/include/netinet/in.h', '/usr/include/sys/socket.h')
        hashes = vm.required(config, 'sha256 -q ' + ' '.join(paths)).decode().splitlines()
        if len(hashes) != len(paths) or any(not re.fullmatch('[a-f0-9]{64}', h) for h in hashes):
            raise ValueError('native route oracle fingerprint failure')
        report['route_native_inputs'] = [{'path': p, 'sha256': h} for p, h in zip(paths, hashes, strict=True)]

    def probe(self, config, report):
        vm = STARTUP.VM
        rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c 'cd /home/arxwall-conformance/src/internal/readcheck; exec /home/arxwall-conformance/readcheck.test -test.v -test.timeout=90s'", timeout=120)
        required = set()
        for path in (ROOT / 'internal/readcheck').glob('*_test.go'):
            required.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', path.read_text(), re.M))
        actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', out.decode(), re.M))
        components = rc == 0 and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')
        report['probes']['independent-components'] = {'exit': rc, 'passed': components, 'required_tests': sorted(required), 'stdout': out.decode(), 'stderr': err.decode()}
        report['independent_components_passed'] = components
        print('Independent components: ' + str(components), flush=True)
        counter_oracle_refusals(vm, config, report)
        invocation = ('/home/arxwall-conformance/arxwall-check --disposable --native '
                      '--core /home/arxwall-startup/arxwall-core '
                      '--control /home/arxwall-startup/arxwallctl '
                      '--console /home/arxwall-conformance/arxwall-console')
        rc, out, err = vm.remote(config, 'ulimit -c 0; ' + invocation, timeout=60)
        root_refused = rc == 1 and not out and err.strip() == b'explicit unprivileged disposable candidates required'
        report['probes']['conformance-root-refusal'] = {'exit': rc, 'refused': root_refused}
        print('Independent checker root refusal: ' + str(root_refused), flush=True)
        rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=600)
        passed = valid_probe(rc, out)
        if passed:
            report['route_counts'] = json.loads(out)['route_counts']
            report['counter_rows'] = json.loads(out)['counter_rows']
        report['probes']['independent-read-composition'] = {
            'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'passed': passed}
        report['independent_checks_passed'] = root_refused and passed
        print('Independent native composition: ' + str(passed), flush=True)
        pf_invocation = ('/home/arxwall-conformance/arxwall-pf-check --disposable '
                         '--core /home/arxwall-startup/arxwall-core '
                         '--control /home/arxwall-startup/arxwallctl '
                         '--console /home/arxwall-conformance/arxwall-console '
                         '--launcher /home/arxwall-helper/launcher')
        probe_pf(vm, config, report, pf_invocation)


def probe_pf(vm, config, report, pf_invocation, *, pressure80=False):
    rc, out, err = vm.remote(config, "ulimit -c 0; su -m nobody -c '" + pf_invocation + "'", timeout=60)
    refused = rc == 1 and not out and err.strip() == b'explicit root disposable PF candidates required'
    report['probes']['pf-controller-unprivileged-refusal'] = {'exit': rc, 'refused': refused}
    rc, out, err = vm.remote(config, 'ulimit -c 0; ' + pf_invocation, timeout=600)
    passed = not err and valid_pf_probe(rc, out, pressure80=pressure80)
    report['probes']['independent-pf-composition'] = {
        'exit': rc, 'stdout': out.decode(), 'stderr': err.decode(), 'passed': passed}
    report['independent_pf_checks_passed'] = refused and passed
    print('Independent PF composition: ' + str(passed), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        spec = importlib.util.spec_from_file_location('startup_fixture', CORE / 'tools/native-startup.py')
        STARTUP = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(STARTUP)
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all three candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = candidate_inputs()
        environment = STARTUP.VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name in ((ROOT, 'arxwall-check'), (ROOT, 'arxwall-pf-check'), (CONSOLE, 'arxwall-console')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                            '.tools/build/' + name + '-openbsd-amd64', './cmd/' + name],
                           cwd=root, env=environment, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
                        '.tools/build/readcheck-openbsd.test', './internal/readcheck'],
                       cwd=ROOT, env=environment, check=True, timeout=180)
        STARTUP.VM.run(None, ReadExperiment(STARTUP.BINDING.fetch_go(), selected, revisions), REPORT, FAILURE)
        result = json.loads(REPORT.read_text())
        result['source_inputs_unchanged'] = (candidate_inputs() == selected and
            result.get('source_sha256') == selected['core'] and result.get('candidate_inputs') == selected and
            result.get('candidate_revisions') == revisions)
        REPORT.write_text(json.dumps(result, indent=2) + '\n')
        if not qualified(result):
            raise SystemExit('Independent native qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Independent native qualification failed; no raw credentials printed.')
