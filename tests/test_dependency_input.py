import hashlib
import io
import tarfile
import unittest
from unittest.mock import patch
from test_persistence import prepare
import test_persistence as baseline_tests

MEMBER = 'usr/palm/services/org.webosbrew.hbchannel.service/bin/dropbear'


def archive(entries):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:gz') as tf:
        for name, data, kind in entries:
            member = tarfile.TarInfo(name)
            member.type = kind
            member.size = len(data) if kind == tarfile.REGTYPE else 0
            member.linkname = 'elsewhere'
            tf.addfile(member, io.BytesIO(data))
    result = b'!<arch>\n'
    for name, blob in [('debian-binary', b'2.0\n'), ('control.tar.gz', b'unused'), ('data.tar.gz', stream.getvalue())]:
        result += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(blob):<10}`\n".encode() + blob + (b'\n' if len(blob) % 2 else b'')
    return result


class DependencyInput(unittest.TestCase):
    def read(self, entries):
        blob = archive(entries)
        pins = {'homebrew_ipk_sha256': prepare.digest(blob), 'dropbear_sha256': prepare.digest(b'fixture')}
        return prepare.bundled_dropbear(blob, pins)

    def test_regular_member(self):
        for name in (MEMBER, './' + MEMBER):
            self.assertEqual(self.read([(name, b'fixture', tarfile.REGTYPE)]), b'fixture')

    def test_bad_package_rejected_before_parse(self):
        with patch.object(prepare.tarfile, 'open') as opened:
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                prepare.bundled_dropbear(b'bad', {'homebrew_ipk_sha256': 'invalid'})
            opened.assert_not_called()

    def test_changed_missing_link_duplicate_rejected(self):
        good = (MEMBER, b'fixture', tarfile.REGTYPE)
        for entries in ([], [(MEMBER, b'changed', tarfile.REGTYPE)], [(MEMBER, b'', tarfile.SYMTYPE)], [good, good], [('/'+MEMBER, b'fixture', tarfile.REGTYPE)]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                self.read(entries)

    def test_no_general_archive_extraction(self):
        with patch.object(prepare.tarfile.TarFile, 'extractall', side_effect=AssertionError('must not extract')):
            self.assertEqual(self.read([('../unused', b'unused', tarfile.REGTYPE), (MEMBER, b'fixture', tarfile.REGTYPE)]), b'fixture')

    def test_prepare_without_separate_binary(self):
        fixture = baseline_tests.BundleTests('test_bundle_receipt_and_modes')
        fixture.setUp()
        try:
            blob = archive([(MEMBER, fixture.binary.read_bytes(), tarfile.REGTYPE)])
            fixture.ipk.write_bytes(blob)
            fixture.manifest['homebrew_ipk_sha256'] = hashlib.sha256(blob).hexdigest()
            import json
            (fixture.here/'baseline.json').write_text(json.dumps(fixture.manifest))
            result = prepare.prepare(fixture.ipk, None, fixture.pub, fixture.out)
            self.assertEqual((fixture.out/'dropbear').read_bytes(), fixture.binary.read_bytes())
            self.assertEqual(len(result['files']), 9)
        finally:
            fixture.doCleanups()
