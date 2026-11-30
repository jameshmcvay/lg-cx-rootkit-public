import argparse
import base64
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('rootkit', ROOT / 'rootkit.py')
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.key = Path(self.temp.name) / 'test key'
        self.key.write_text('fixture, not a private key')
        self.args = argparse.Namespace(host='192.0.2.10', key=str(self.key), port=9922,
            known_hosts=None, accept_new_host_key=False, legacy_rsa=False)

    def test_import_has_no_network(self):
        self.assertTrue(callable(host.main))

    def test_remote_payload_preserves_arguments_without_shell_expansion(self):
        request = host.make_request('run', ['/bin/echo', 'a b', '$(touch /tmp/nope)', "a'b", 'café'])
        command = host.ssh_command(self.args, request)
        self.assertEqual(command[-2], 'prisoner@192.0.2.10')
        remote = shlex.split(command[-1])
        self.assertEqual(remote[:2], ['python', '-c'])
        self.assertEqual(remote[3], '--request')
        self.assertEqual(json.loads(base64.b64decode(remote[4])), request)
        self.assertNotIn('$(touch', command[-1])

    def test_strict_host_key_default(self):
        command = host.ssh_command(self.args, host.make_request('check'))
        self.assertIn('StrictHostKeyChecking=yes', command)
        self.assertNotIn('StrictHostKeyChecking=no', command)
        self.assertNotIn('HostKeyAlgorithms=+ssh-rsa', command)
        self.assertIn('ForwardAgent=no', command)
        self.assertIn('ClearAllForwardings=yes', command)

    def test_explicit_first_use_and_rsa(self):
        self.args.accept_new_host_key = self.args.legacy_rsa = True
        self.args.known_hosts = str(Path(self.temp.name) / 'known hosts')
        command = host.ssh_command(self.args, host.make_request('check'))
        self.assertIn('StrictHostKeyChecking=accept-new', command)
        self.assertIn('HostKeyAlgorithms=+ssh-rsa', command)
        self.assertIn('UserKnownHostsFile=' + self.args.known_hosts, command)

    def test_devnull_host_keys_refused(self):
        self.args.known_hosts = '/dev/null'
        with self.assertRaises(ValueError):
            host.ssh_command(self.args, host.make_request('check'))

    def test_missing_key_refused_before_transport(self):
        for value in (None, str(self.key.parent / 'missing')):
            self.args.key = value
            with self.assertRaises(ValueError):
                host.ssh_command(self.args, host.make_request('prove'))

    def test_bad_target_refused(self):
        for value in (None, '', '-oProxyCommand=evil', 'foo;echo bad', 'a b', 'user@host', 'a\n-b'):
            self.args.host = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                host.ssh_command(self.args, host.make_request('check'))

    def test_bad_port(self):
        for value in (0, -1, 65536):
            self.args.port = value
            with self.assertRaises(ValueError):
                host.ssh_command(self.args, host.make_request('check'))

    def test_shell_and_commands_do_not_request_unsupported_tv_pty(self):
        for request in (host.make_request('shell'), host.make_request('shell', system=True),
                        host.make_request('run', ['/usr/bin/id'])):
            command = host.ssh_command(self.args, request)
            self.assertIn('-T', command)
            self.assertNotIn('-tt', command)

    def test_bad_requests(self):
        for mode, args, system in [('other', [], False), ('run', [], False),
                                  ('run', ['id'], False), ('run', ['/bin/echo', '\0'], False),
                                  ('check', ['/bin/sh'], False), ('audit', [], True),
                                  ('run', ['/bin/echo', 'x'*4097], False)]:
            with self.subTest(mode=mode, args=args), self.assertRaises(ValueError):
                host.make_request(mode, args, system)

    def test_parser_run_system(self):
        args = host.parser().parse_args(['run', '--system', '--', '/bin/sh', '-c', 'exit 7'])
        self.assertEqual(host.make_request(args.action, args.command, args.system),
                         dict(mode='run', argv=['/bin/sh', '-c', 'exit 7'], system=True))

    def test_cli_propagates_ssh_exit_status(self):
        with patch.object(host.subprocess, 'call', return_value=7) as call:
            self.assertEqual(host.main(['--host', '192.0.2.10', '--key', str(self.key),
                                       'run', '--', '/bin/sh', '-c', 'exit 7']), 7)
            self.assertEqual(call.call_count, 1)

    def test_cli_never_connects_with_invalid_request(self):
        with patch.object(host.subprocess, 'call') as call:
            with self.assertRaises(SystemExit):
                host.main(['run', '--', 'id'])
            call.assert_not_called()

    def test_help_without_key_or_network(self):
        result = subprocess.run([sys.executable, str(ROOT/'rootkit.py'), '--help'], capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'prove', result.stdout)


if __name__ == '__main__':
    unittest.main()
