#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Qualify fixed C worker architecture primitives, not a production service."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('rules', ROOT / 'tools/native-rules.py')
RULES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RULES)
VM = RULES.VM
REPORT = ROOT / '.tools/native-worker-report.json'
FAILURE = ROOT / '.tools/native-worker-failure.json'
ASSERTIONS = ('fixed_exec_transition', 'jail_and_ids_persist',
              'clean_environment_and_fds', 'readonly_prepledge_ticket',
              'timeout_killed_and_reaped', 'bounded_complete_output_only')


def qualified(report):
    if not RULES.qualified(report):
        return False
    probe = report.get('probes', {}).get('worker-boundary', {})
    try:
        facts = json.loads(probe.get('stdout', ''))
    except (TypeError, ValueError):
        return False
    return (probe.get('exit') == 0 and isinstance(facts, dict) and
            set(facts) == set(ASSERTIONS) and all(facts[key] is True for key in ASSERTIONS))


class WorkerExperiment(RULES.RulesExperiment):
    def source_hashes(self):
        return super().source_hashes() | {'tools/native-worker.py': VM.digest(Path(__file__))}

    def prepare(self, config, report):
        super().prepare(config, report)
        report['kind'] = 'native-fixed-c-worker-architecture-not-production-or-m1-acceptance'
        script = '''set -eu
cd /home/arxwall-binding/src
install -d -m 755 /home/arxwall-helper/worker-jail
cc -Wall -Wextra -Werror -O2 -static -o /home/arxwall-helper/worker-jail/worker tools/native-helper/worker-child.c
cc -Wall -Wextra -Werror -O2 -o /home/arxwall-helper/worker-boundary tools/native-helper/worker-boundary.c
chmod 555 /home/arxwall-helper/worker-jail/worker /home/arxwall-helper/worker-boundary
printf 'public synthetic marker\\n' > /home/arxwall-helper/worker-jail/sentinel
chmod 444 /home/arxwall-helper/worker-jail/sentinel
'''
        VM.required(config, script, timeout=120)
        files = ['/home/arxwall-helper/worker-boundary', '/home/arxwall-helper/worker-jail/worker']
        hashes = VM.required(config, 'sha256 -q ' + ' '.join(files)).decode().splitlines()
        if len(hashes) != len(files):
            raise ValueError('invalid worker architecture input hashes')
        report['worker_native_sha256'] = dict(zip(files, hashes, strict=True))

    def probe(self, config, report):
        super().probe(config, report)
        rc, out, err = VM.remote(config, '/home/arxwall-helper/worker-boundary', timeout=15)
        report['probes']['worker-boundary'] = {'exit': rc, 'stdout': out.decode(), 'stderr': err.decode()}
        print('Fixed worker architecture: exit ' + str(rc), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT):
            raise ValueError('commit the worker architecture candidate before qualification')
        experiment = WorkerExperiment(RULES.HELPER.BINDING.fetch_go())
        selected = experiment.source_hashes()
        VM.run(None, experiment, REPORT, FAILURE)
        report = json.loads(REPORT.read_text())
        report['source_inputs_unchanged'] = experiment.source_hashes() == selected
        REPORT.write_text(json.dumps(report, indent=2) + '\n')
        if not qualified(report):
            raise SystemExit('Native worker architecture qualification failed; private diagnostics retained.')
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Native worker architecture qualification failed; no raw credentials printed.')
