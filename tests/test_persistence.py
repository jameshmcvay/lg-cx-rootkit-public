import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prepare', ROOT / 'persistence/prepare.py')
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


def key(kind=b'ssh-ed25519', fields=None):
    fields = [kind, bytes(range(32))] if fields is None else fields
    wire = b''.join(struct.pack('>I', len(p)) + p for p in fields)
    return kind + b' ' + base64.b64encode(wire) + b' fixture-comment\n'


class PublicKeyTests(unittest.TestCase):
    def test_ed25519_and_comment_removal(self):
        self.assertEqual(prepare.public_key(key()), b' '.join(key().split()[:2]) + b'\n')

    def test_rsa(self):
        value = key(b'ssh-rsa', [b'ssh-rsa', b'\x01\x00\x01', b'\x00\x90\x11'])
        self.assertTrue(prepare.public_key(value).startswith(b'ssh-rsa '))

    def test_private_key_options_multiple_and_malformed_refused(self):
        samples = [b'-----BEGIN OPENSSH PRIVATE KEY-----', b'command="sh" ' + key(),
                   key() + key(), b'ssh-ed25519 !!!',
                   key(fields=[b'ssh-rsa', bytes(32)]), key(fields=[b'ssh-ed25519', b'x']),
                   key(b'ssh-rsa', [b'ssh-rsa', b'\x80', b'\x01']), b'']
        for sample in samples:
            with self.subTest(sample=sample[:20]), self.assertRaises(ValueError):
                prepare.public_key(sample)


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.here = self.root / 'persistence'
        self.here.mkdir()
        (self.root / 'docs').mkdir()
        for name in ('PERSISTENCE.md', 'PERSISTENCE-RECOVERY.md', 'PERSISTENCE-VALIDATION.md', 'DEPENDENCIES.md'):
            (self.root / 'docs' / name).write_text('fixture\n')
        self.ipk = self.root / 'input.ipk'
        self.binary = self.root / 'dropbear'
        self.pub = self.root / 'public.key'
        self.out = self.root / 'bundle'
        self.ipk.write_bytes(b'fixture ipk')
        self.binary.write_bytes(b'fixture binary')
        self.pub.write_bytes(key())
        startup = self.here / 'startup.sh'
        startup.write_text('#!/bin/sh\nexit 0\n')
        self.manifest = {name: hashlib.sha256(p.read_bytes()).hexdigest() for name, p in
                         [('homebrew_ipk_sha256', self.ipk), ('dropbear_sha256', self.binary),
                          ('startup_sha256', startup)]}
        (self.here / 'baseline.json').write_text(json.dumps(self.manifest))
        patcher = patch.object(prepare, 'HERE', self.here)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_prepare(self):
        return prepare.prepare(self.ipk, self.binary, self.pub, self.out)

    def test_bundle_receipt_and_modes(self):
        receipt = self.run_prepare()
        self.assertFalse(receipt['automatic_installer'])
        self.assertEqual(len(receipt['files']), 9)
        for name, sha in receipt['files'].items():
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), sha)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.out / 'authorized_keys').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.out / 'startup.sh').stat().st_mode & 0o777, 0o700)
        self.assertNotIn(b'fixture-comment', (self.out / 'authorized_keys').read_bytes())

    def test_each_dependency_pin_refuses_tampering(self):
        for file in (self.ipk, self.binary, self.here / 'startup.sh'):
            original = file.read_bytes()
            file.write_bytes(original + b'bad')
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                self.run_prepare()
            self.assertFalse(self.out.exists())
            file.write_bytes(original)

    def test_existing_output_is_untouched(self):
        self.out.mkdir()
        sentinel = self.out / 'keep'
        sentinel.write_text('keep')
        with self.assertRaisesRegex(ValueError, 'must not exist'):
            self.run_prepare()
        self.assertEqual(sentinel.read_text(), 'keep')

    def test_symlink_input_refused(self):
        link = self.root / 'linked-key'
        link.symlink_to(self.pub)
        self.pub = link
        with self.assertRaisesRegex(ValueError, 'non-symlink'):
            self.run_prepare()

    def test_dangling_output_symlink_preserved(self):
        self.out.symlink_to(self.root / 'missing')
        with self.assertRaisesRegex(ValueError, 'must not exist'):
            self.run_prepare()
        self.assertTrue(self.out.is_symlink())

    def test_bad_key_leaves_no_output(self):
        self.pub.write_bytes(b'not a public key')
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.assertFalse(self.out.exists())

    def test_copy_failure_cleans_staging(self):
        with patch.object(prepare.shutil, 'copyfile', side_effect=OSError('fixture failure')):
            with self.assertRaises(OSError):
                self.run_prepare()
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.root.glob('.rootkit-bundle-*')), [])

    def test_publish_failure_cleans_partial_output(self):
        with patch.object(prepare.os, 'rename', side_effect=OSError('fixture failure')):
            with self.assertRaises(OSError):
                self.run_prepare()
        self.assertFalse(self.out.exists())
        self.assertEqual(list(self.root.glob('.rootkit-bundle-*')), [])


class BaselineTests(unittest.TestCase):
    def test_preserved_startup_matches_historical_receipt(self):
        baseline = json.loads((ROOT / 'persistence/baseline.json').read_text())
        index = json.loads((ROOT / 'persistence/evidence/source-hashes.json').read_text())
        actual = hashlib.sha256((ROOT / 'persistence/startup.sh').read_bytes()).hexdigest()
        self.assertEqual(actual, baseline['startup_sha256'])
        self.assertEqual(actual, index['startup.sh'])
        self.assertEqual(len(index), 14)
        self.assertIn(baseline['dropbear_sha256'], (ROOT / 'persistence/startup.sh').read_text())

    def test_shell_syntax_only(self):
        subprocess.run(['sh', '-n', str(ROOT / 'persistence/startup.sh')], check=True)


if __name__ == '__main__':
    unittest.main()
