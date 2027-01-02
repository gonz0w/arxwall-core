# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the actual read-only push audit against inert GitHub records."""
import json
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / '.github/workflows'


def workflow(name):
    return yaml.safe_load((WORKFLOWS / (name + '.yml')).read_text())


class MainAudit(unittest.TestCase):
    def test_main_never_requests_foundation(self):
        foundation = workflow('repository')
        self.assertEqual(foundation.get('on', foundation.get(True)),
                         {'pull_request': None, 'workflow_dispatch': None})
        self.assertNotIn('if', foundation['jobs']['hygiene'])
        audit = workflow('source-audit')
        self.assertEqual(audit.get('on', audit.get(True)), {'push': {'branches': ['main']}})
        job = audit['jobs']['audit']
        self.assertNotIn('if', job)
        self.assertEqual(job['runs-on'], 'ubuntu-24.04')
        self.assertEqual(job['permissions'], {'contents': 'read', 'checks': 'read', 'pull-requests': 'read'})
        step, = job['steps']
        self.assertNotIn('if', step)
        self.assertEqual(step['env']['BEFORE'], '${{ github.event.before }}')

    def test_signed_squash_requires_complete_evidence(self):
        script = workflow('source-audit')['jobs']['audit']['steps'][0]['run']
        code = compile('\n'.join(script.splitlines()[1:-1]), '<audit>', 'exec')
        for fault in ('none', 'signature', 'parent', 'tree', 'no-pr', 'two-prs', 'wrong-base',
                      'missing', 'duplicate', 'truncated', 'publisher', 'skipped'):
            pr = dict(merged_at='now', merge_commit_sha='new', base={'ref': 'other' if fault == 'wrong-base' else 'main'},
                      head={'sha': 'head'}, number=1)
            checks = [dict(name=name, app={'id': 15368}, id=i, conclusion='success')
                      for i, name in enumerate(('repo-hygiene', 'pr-title', 'dco'))]
            if fault == 'publisher':
                checks[0]['app']['id'] = 0
            if fault == 'skipped':
                checks[0]['conclusion'] = 'skipped'
            if fault == 'missing':
                checks.pop()
            if fault == 'duplicate':
                checks.append(checks[0])
            records = {
                'commits/new': dict(commit=dict(verification={'verified': fault != 'signature'}, tree='tree'),
                                    parents=[{'sha': 'wrong' if fault == 'parent' else 'old'}]),
                'commits/head': dict(commit=dict(tree='other' if fault == 'tree' else 'tree')),
                'commits/new/pulls': [] if fault == 'no-pr' else [pr, pr] if fault == 'two-prs' else [pr],
                'commits/head/check-runs?per_page=100': dict(check_runs=checks, total_count=99 if fault == 'truncated' else len(checks)),
            }

            def respond(args, timeout):
                self.assertEqual(args[:2], ['gh', 'api'])
                return json.dumps(records[args[2].removeprefix('repos/fixture/')])

            with self.subTest(fault=fault), patch.dict(os.environ, GITHUB_SHA='new', GITHUB_REPOSITORY='fixture', BEFORE='old'), patch.object(subprocess, 'check_output', respond):
                if fault == 'none':
                    exec(code, {})
                else:
                    with self.assertRaises((SystemExit, ValueError)):
                        exec(code, {})
