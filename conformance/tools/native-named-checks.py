#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Independent consumer component profile, never native ntpd composition."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE, CONSOLE = ROOT.parent / 'arxwall-core', ROOT.parent / 'arxwall-console'
REPORT, FAILURE = ROOT / '.tools/native-named-checks-report.json', ROOT / '.tools/native-named-checks-failure.json'
VM = None
KIND = 'independent-named-service-check-consumers-not-daemon-composition-or-m1'
CHECKS = [
    'named-unconfigured-core-api-cli-console-and-unknown-service-health',
    'named-core-auth-method-body-and-literal-selector-denials',
    'named-published-vectors-cli-original-bytes-and-one-read',
    'named-compiled-console-full-fragment-results-freshness-and-times',
    'named-compiled-consumer-query-auth-and-refresh-boundaries',
    'named-future-values-escaped-and-never-success',
    'named-malformed-evidence-and-generation-mismatch-refused',
    'named-owned-product-and-listener-cleanup',
]
PROBES = ('independent-component-tests', 'named-controller-root-refusal', 'independent-named-consumers')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs(root, directories, extra):
    paths = [root / name for name in extra]
    for directory in directories:
        path = root / directory
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('symlinked candidate directory')
        paths += sorted(p for p in path.rglob('*') if p.suffix in ('.go', '.json') and p.is_file())
    if any(not p.is_file() or p.is_symlink() or any(x.is_symlink() for x in p.parents) for p in paths):
        raise ValueError('invalid candidate input')
    return {str(p.relative_to(root)): digest(p) for p in paths}


def infrastructure(root):
    return tuple(str(p.relative_to(root)) for p in sorted((root / 'tools/native-spike').rglob('*')) if p.is_file())


def candidate_inputs():
    common = ('go.mod', '.go-version', 'tools/go.sh', 'tools/go-artifacts.json')
    return {
        'core': inputs(CORE, ('cmd/arxwall-core', 'cmd/arxwallctl', 'internal'), common +
                       ('tools/native-spike.py', 'tools/native-vm.json') + infrastructure(CORE)),
        'console': inputs(CONSOLE, ('cmd/arxwall-console', 'internal'), common +
                          ('internal/console/templates/console.html', 'internal/console/assets/console.css',
                           'internal/console/assets/console.js', 'internal/console/assets/htmx.min.js',
                           'third_party/htmx.json', 'third_party/htmx-LICENSE.txt')),
        'conformance': inputs(ROOT, ('cmd/arxwall-named-check', 'internal/readcheck'), common +
                              ('tools/native-named-checks.py', 'tools/tests/test_native_named_checks.py',
                               'testdata/management-v1-examples.json', 'testdata/provenance.json')),
    }


def valid_probe(exit_code, data):
    if type(exit_code) is not int or exit_code != 0 or not data or len(data) > 8192:
        return False
    try:
        def unique(pairs):
            out = {}
            for key, value in pairs:
                if key in out:
                    raise ValueError('duplicate receipt field')
                out[key] = value
            return out
        v = json.loads(data, object_pairs_hook=unique)
        return (isinstance(v, dict) and set(v) == {'version', 'kind', 'profile', 'passed'} and
                type(v['version']) is int and v['version'] == 1 and v['kind'] == KIND and
                v['profile'] == 'openbsd-7.9-amd64' and v['passed'] == CHECKS)
    except (ValueError, TypeError, KeyError):
        return False


def qualified(report):
    try:
        p = report['probes']
        return (all(report.get(k) is True for k in ('independent_components_passed', 'source_inputs_unchanged',
                    'bootstrap_key_rejected', 'observation_snapshot_unchanged', 'vm_teardown', 'baseline_unchanged')) and
                report.get('service_snapshot_kind') == 'passive-accounting-name-set' and
                set(p) == set(PROBES) and p['independent-component-tests']['passed'] is True and
                type(p['independent-component-tests']['exit']) is int and p['independent-component-tests']['exit'] == 0 and
                type(p['named-controller-root-refusal']['exit']) is int and p['named-controller-root-refusal']['exit'] == 1 and
                p['named-controller-root-refusal']['refused'] is True and
                p['independent-named-consumers']['stderr'] == '' and
                valid_probe(p['independent-named-consumers']['exit'], p['independent-named-consumers']['stdout']))
    except (KeyError, TypeError):
        return False


def process_names(data):
    if not data or len(data) > 4 << 20 or not data.endswith(b'\n'):
        raise ValueError('incomplete process census')
    rows = data.decode('ascii').splitlines()
    if len(rows) > 16384 or any(not row.strip() or len(row) > 4096 or
                              any(ord(c) < 32 or ord(c) > 126 for c in row) for row in rows):
        raise ValueError('invalid process census')
    return ('\n'.join(sorted(set(rows))) + '\n').encode()


def configure_snapshots():
    VM.SNAPSHOTS = dict(VM.SNAPSHOTS, services='/bin/ps -A -o ucomm=')
    original = VM.snapshot
    def snapshot(config):
        values = original(config)
        return values | {'services': process_names(values['services'])}
    VM.snapshot = snapshot


class ConsumerExperiment:
    def __init__(self, selected, revisions):
        self.selected, self.revisions = selected, revisions

    def source_hashes(self):
        if candidate_inputs() != self.selected:
            raise ValueError('candidate changed after build selection')
        return self.selected['core']

    def prepare(self, config, report):
        original = VM.remote
        def preparation(config, script, data=None, timeout=30):
            return VM.command(['ssh', '-oConnectTimeout=15', '-F', str(config), 'spike', script], timeout, data)
        VM.remote = preparation
        try:
            self._prepare(config, report)
        finally:
            VM.remote = original

    def _prepare(self, config, report):
        report.update(kind=KIND, candidate_inputs=self.selected, candidate_revisions=self.revisions,
                      service_snapshot_kind='passive-accounting-name-set', preparation_ssh_connect_seconds=15)
        report['consumer_binary_sha256'], report['consumer_build_info'] = {}, {}
        VM.required(config, 'install -d -m 755 /home/arxwall-consumers/internal/readcheck /home/arxwall-consumers/testdata')
        files = [(CORE, 'core'), (CORE, 'ctl'), (CONSOLE, 'console'), (ROOT, 'named-check'), (ROOT, 'readcheck.test')]
        for root, name in files:
            source = root / '.tools/build' / ('consumer-' + name + '-openbsd-amd64')
            if source.is_symlink() or not source.is_file():
                raise ValueError('invalid consumer binary')
            dest = '/home/arxwall-consumers/' + name
            VM.required(config, 'cat > ' + dest, source.read_bytes(), timeout=180)
            if VM.required(config, 'sha256 -q ' + dest).decode().strip() != digest(source):
                raise ValueError('staged consumer integrity failure')
            VM.required(config, 'chmod 555 ' + dest)
            report['consumer_binary_sha256'][name] = digest(source)
            report['consumer_build_info'][name] = subprocess.check_output(
                ['sh', 'tools/go.sh', 'version', '-m', str(source)], cwd=root, text=True).splitlines()
            print('Staged consumer binary: ' + name, flush=True)
        source = ROOT / 'testdata/management-v1-examples.json'
        dest = '/home/arxwall-consumers/testdata/management-v1-examples.json'
        VM.required(config, 'cat > ' + dest, source.read_bytes())
        VM.required(config, 'chmod 644 ' + dest)
        if VM.required(config, 'sha256 -q ' + dest).decode().strip() != digest(source):
            raise ValueError('staged vector integrity failure')

    def probe(self, config, report):
        required = set()
        for p in (ROOT / 'internal/readcheck').glob('*_test.go'):
            required.update(re.findall(r'^func ((?:Test|Fuzz)\w+)\(', p.read_text(), re.M))
        rc, out, err = VM.remote(config, "ulimit -c 0; su -m nobody -c 'cd /home/arxwall-consumers/internal/readcheck; exec /home/arxwall-consumers/readcheck.test -test.v -test.timeout=180s'", timeout=210)
        actual = set(re.findall(r'^--- PASS: ((?:Test|Fuzz)\w+) ', out.decode(), re.M))
        passed = type(rc) is int and rc == 0 and bool(required) and required <= actual and out.decode().rstrip().endswith('PASS')
        report['probes']['independent-component-tests'] = dict(exit=rc, passed=passed, required_tests=sorted(required), stdout=out.decode(), stderr=err.decode())
        report['independent_components_passed'] = passed
        print('Independent components: ' + str(passed), flush=True)
        invocation = '/home/arxwall-consumers/named-check --disposable --native --core /home/arxwall-consumers/core --control /home/arxwall-consumers/ctl --console /home/arxwall-consumers/console'
        rc, out, err = VM.remote(config, 'ulimit -c 0; ' + invocation, timeout=30)
        refused = rc == 1 and out == b'' and err.strip() == b'explicit unprivileged disposable candidates required'
        report['probes']['named-controller-root-refusal'] = dict(exit=rc, refused=refused)
        rc, out, err = VM.remote(config, "ulimit -c 0; su -m nobody -c '" + invocation + "'", timeout=300)
        report['probes']['independent-named-consumers'] = dict(exit=rc, stdout=out.decode(), stderr=err.decode())
        print('Independent named consumers: ' + str(valid_probe(rc, out) and not err), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        REPORT.unlink(missing_ok=True)
        FAILURE.unlink(missing_ok=True)
        spec = importlib.util.spec_from_file_location('native_vm', CORE / 'tools/native-spike.py')
        VM = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(VM)
        configure_snapshots()
        revisions = {}
        for name, root in (('core', CORE), ('console', CONSOLE), ('conformance', ROOT)):
            if subprocess.check_output(['git', 'status', '--porcelain'], cwd=root):
                raise ValueError('commit all candidates before qualification')
            revisions[name] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        selected = candidate_inputs()
        env = VM.environment() | {'GOOS': 'openbsd', 'GOARCH': 'amd64', 'CGO_ENABLED': '0'}
        for root, name, package in ((CORE, 'core', './cmd/arxwall-core'), (CORE, 'ctl', './cmd/arxwallctl'),
                                    (CONSOLE, 'console', './cmd/arxwall-console'), (ROOT, 'named-check', './cmd/arxwall-named-check')):
            subprocess.run(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o',
                            '.tools/build/consumer-' + name + '-openbsd-amd64', package], cwd=root, env=env, check=True, timeout=180)
        subprocess.run(['sh', 'tools/go.sh', 'test', '-c', '-trimpath', '-buildvcs=false', '-o',
                        '.tools/build/consumer-readcheck.test-openbsd-amd64', './internal/readcheck'], cwd=ROOT, env=env, check=True, timeout=180)
        VM.run(None, ConsumerExperiment(selected, revisions), REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = (candidate_inputs() == selected and report['source_sha256'] == selected['core'] and
                                            report['candidate_inputs'] == selected and report['candidate_revisions'] == revisions)
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise ValueError('incomplete named consumer qualification')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Named consumer component qualification failed; private diagnostics retained.')
