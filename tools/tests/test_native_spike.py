# SPDX-License-Identifier: BSD-3-Clause
"""Isolation and input-integrity guards for the disposable native research VM."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('native_spike', Path(__file__).resolve().parents[1] / 'native-spike.py')
SPIKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SPIKE)


class NativeSpikeTests(unittest.TestCase):
    def test_changed_or_symlinked_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            original = Path(folder) / 'image'
            original.write_bytes(b'verified-fixture')
            expected = SPIKE.digest(original)
            SPIKE.verify(original, expected)
            alias = Path(folder) / 'alias'
            alias.symlink_to(original)
            with self.assertRaises(ValueError):
                SPIKE.verify(alias, expected)
            original.write_bytes(b'changed-fixture')
            with self.assertRaises(ValueError):
                SPIKE.verify(original, expected)

    def test_vm_has_snapshot_no_host_mount_and_no_external_egress(self):
        args = SPIKE.qemu_args(Path('/private/image.qcow2'), 12345, Path('/private/run'))
        self.assertIn('-snapshot', args)
        network = args[args.index('-netdev') + 1]
        self.assertIn('restrict=on', network)
        self.assertIn('hostfwd=tcp:127.0.0.1:12345-', network)
        self.assertFalse(any(item in args for item in ('-virtfs', '-fsdev', '-smb', '-nic')))
        with self.assertRaises(ValueError):
            SPIKE.qemu_args(Path('/private/image,host.qcow2'), 12345, Path('/private/run'))

    def test_credentials_and_agent_are_not_inherited(self):
        with patch.dict(os.environ, {'PATH': '/tools', 'AWS_PROFILE': 'fixture',
                                     'GH_TOKEN': 'fixture', 'SSH_AUTH_SOCK': '/fixture'}, clear=True):
            self.assertEqual(SPIKE.environment(), {'PATH': '/tools', 'LANG': 'C', 'LC_ALL': 'C'})

    def test_noisy_or_stalled_preparation_is_terminated(self):
        with patch.object(SPIKE, 'MAX_OUTPUT', 256):
            with self.assertRaises(ValueError):
                SPIKE.command(['/bin/sh', '-c', 'while :; do printf noisy; done'], timeout=3)
        with self.assertRaises(ValueError):
            SPIKE.command(['/bin/sh', '-c', 'sleep 30 & wait'], timeout=0.05)

    def test_ssh_uses_private_known_hosts_without_agent_forwarding(self):
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            text = SPIKE.ssh_config(work, 12345, work / 'key with spaces').read_text()
            self.assertIn('HostName 127.0.0.1', text)
            self.assertIn('IdentityAgent none', text)
            self.assertIn('ForwardAgent no', text)
            self.assertIn('GlobalKnownHostsFile /dev/null', text)
            self.assertIn('IdentitiesOnly yes', text)
            self.assertIn('"' + str(work / 'key with spaces') + '"', text)

    def test_route_comparison_ignores_only_activity_counts(self):
        header = b'Routing tables\n\nInternet:\nDestination Gateway Flags Refs Use Mtu Prio Iface\n'
        before = header + b'192.0.2/24 192.0.2.1 UCn 1 10 - 4 vio0\n'
        activity = header + b'192.0.2/24 192.0.2.1 UCn 2 20 - 4 vio0\n'
        changed = header + b'192.0.2/24 192.0.2.2 UCn 2 20 - 4 vio0\n'
        self.assertEqual(SPIKE.route_topology(before), SPIKE.route_topology(activity))
        self.assertNotEqual(SPIKE.route_topology(before), SPIKE.route_topology(changed))
        with self.assertRaises(ValueError):
            SPIKE.route_topology(header + b'truncated route\n')

    def test_dangling_cache_symlink_cannot_redirect_writes(self):
        with tempfile.TemporaryDirectory() as folder:
            cache = Path(folder) / 'cache'
            cache.mkdir()
            outside = Path(folder) / 'outside'
            name = next(iter(SPIKE.PIN['assets']))
            (cache / name).symlink_to(outside)
            with patch.object(SPIKE, 'CACHE', cache), self.assertRaises(ValueError):
                SPIKE.fetch(None)
            self.assertFalse(outside.exists())

    def test_transient_ssh_timeout_does_not_abort_boot(self):
        process = Mock()
        process.poll.return_value = None
        ready = (0, b'OpenBSD\n7.9\namd64\n', b'')
        with patch.object(SPIKE, 'remote', side_effect=[ValueError('fixture timeout'), ready]) as remote, patch.object(SPIKE.time, 'sleep'):
            SPIKE.wait_for_boot(process, Path('/private/config'))
        self.assertEqual(remote.call_count, 2)

    def test_wrong_native_profile_is_not_retried_as_transient(self):
        process = Mock()
        process.poll.return_value = None
        with patch.object(SPIKE, 'remote', return_value=(0, b'OtherBSD\n7.9\namd64\n', b'')), self.assertRaises(ValueError):
            SPIKE.wait_for_boot(process, Path('/private/config'))
