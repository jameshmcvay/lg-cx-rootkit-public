#!/usr/bin/env python3
"""Prepare a pinned SSH-only baseline bundle locally; never contact or modify a TV."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
import tarfile

HERE = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('input must be a regular, non-symlink file: ' + path.name)
    return path.read_bytes()


def public_key(data):
    """Only one bare public key; comments are omitted from the resulting bundle."""
    try:
        lines = data.decode('ascii').strip().splitlines()
        if len(lines) != 1:
            raise ValueError('supply exactly one public key')
        fields = lines[0].split()
        if len(fields) < 2 or fields[0] not in ('ssh-rsa', 'ssh-ed25519'):
            raise ValueError('expected plain RSA or Ed25519 public key, without options')
        blob = base64.b64decode(fields[1], validate=True)
        parts = []
        while blob:
            if len(blob) < 4:
                raise ValueError('truncated public key')
            size = struct.unpack('>I', blob[:4])[0]
            if size > len(blob) - 4:
                raise ValueError('truncated public key field')
            parts.append(blob[4:4 + size])
            blob = blob[4 + size:]
        if not parts or parts[0] != fields[0].encode('ascii'):
            raise ValueError('public key type mismatch')
        if fields[0] == 'ssh-ed25519':
            if len(parts) != 2 or len(parts[1]) != 32:
                raise ValueError('invalid Ed25519 public key')
        elif len(parts) != 3 or not all(parts[1:]) or any(
                p[0] & 0x80 or int.from_bytes(p, 'big') == 0 for p in parts[1:]):
            raise ValueError('invalid RSA public key fields')
        return (fields[0] + ' ' + fields[1] + '\n').encode('ascii')
    except (UnicodeError, TypeError) as exc:
        raise ValueError('invalid public key encoding') from exc


def bundled_dropbear(ipk, baseline):
    """Read one regular member only after verifying the complete official package."""
    if digest(ipk) != baseline['homebrew_ipk_sha256']:
        raise ValueError('hash mismatch: homebrew-channel-0.7.3.ipk')
    if not ipk.startswith(b'!<arch>\n'):
        raise ValueError('invalid Homebrew IPK header')
    offset, members = 8, {}
    while offset < len(ipk):
        header = ipk[offset:offset + 60]
        if len(header) != 60 or header[58:] != b'`\n':
            raise ValueError('invalid Homebrew ar member')
        name = header[:16].decode('ascii').strip().rstrip('/')
        size = int(header[48:58])
        end = offset + 60 + size
        if size < 0 or end > len(ipk) or name in members:
            raise ValueError('invalid Homebrew ar size/duplicate')
        members[name] = ipk[offset + 60:end]
        offset = end + size % 2
    if set(members) != {'debian-binary', 'control.tar.gz', 'data.tar.gz'} or members['debian-binary'] != b'2.0\n':
        raise ValueError('unexpected Homebrew archive members')
    wanted = 'usr/palm/services/org.webosbrew.hbchannel.service/bin/dropbear'
    result = None
    with tarfile.open(fileobj=io.BytesIO(members['data.tar.gz']), mode='r:gz') as archive:
        for member in archive:
            if member.name.lstrip('./') != wanted:
                continue
            if member.name not in (wanted, './' + wanted) or result is not None or not member.isfile() or member.issparse():
                raise ValueError('invalid/duplicate Dropbear archive member')
            result = archive.extractfile(member).read()
    if result is None or digest(result) != baseline['dropbear_sha256']:
        raise ValueError('missing or hash-mismatched bundled Dropbear')
    return result


def prepare(homebrew_ipk, dropbear, authorized_key, output):
    baseline = json.loads((HERE / 'baseline.json').read_text())
    ipk = read_regular(homebrew_ipk)
    content = {
        'homebrew-channel-0.7.3.ipk': ipk,
        'dropbear': read_regular(dropbear) if dropbear is not None else bundled_dropbear(ipk, baseline),
        'startup.sh': read_regular(HERE / 'startup.sh'),
        'authorized_keys': public_key(read_regular(authorized_key)),
    }
    for name, pin in (('homebrew-channel-0.7.3.ipk', 'homebrew_ipk_sha256'),
                      ('dropbear', 'dropbear_sha256'), ('startup.sh', 'startup_sha256')):
        if digest(content[name]) != baseline[pin]:
            raise ValueError('hash mismatch: ' + name)
    output = Path(output).absolute()
    if output.exists() or output.is_symlink():
        raise ValueError('output must not exist')
    if not output.parent.is_dir():
        raise ValueError('output parent directory must already exist')
    # Build in a private sibling directory, then exclusively reserve the destination.
    # Never merge with or replace an existing recovery bundle.
    stage = Path(tempfile.mkdtemp(prefix='.rootkit-bundle-', dir=output.parent))
    reserved = False
    try:
        for name, data in content.items():
            (stage / name).write_bytes(data)
            (stage / name).chmod(0o700 if name in ('dropbear', 'startup.sh') else 0o600)
        for name, source in (
            ('PERSISTENCE.md', HERE.parent / 'docs/PERSISTENCE.md'),
            ('DEPENDENCIES.md', HERE.parent / 'docs/DEPENDENCIES.md'),
            ('PERSISTENCE-RECOVERY.md', HERE.parent / 'docs/PERSISTENCE-RECOVERY.md'),
            ('PERSISTENCE-VALIDATION.md', HERE.parent / 'docs/PERSISTENCE-VALIDATION.md'),
            ('baseline.json', HERE / 'baseline.json'),
        ):
            shutil.copyfile(source, stage / name)
            (stage / name).chmod(0o600)
        receipt = {'schema': 1, 'kind': 'offline-ssh-baseline-bundle',
                   'automatic_installer': False, 'baseline': baseline,
                   'files': {p.name: digest(p.read_bytes()) for p in sorted(stage.iterdir())}}
        (stage / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        (stage / 'receipt.json').chmod(0o600)
        output.mkdir(mode=0o700)
        reserved = True
        for p in stage.iterdir():
            os.rename(str(p), str(output / p.name))
    except BaseException:
        if reserved:
            shutil.rmtree(output)
        raise
    finally:
        shutil.rmtree(stage)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--homebrew-ipk', required=True, type=Path)
    parser.add_argument('--dropbear', type=Path, help='optional pinned binary; otherwise read it from the verified Homebrew IPK')
    parser.add_argument('--authorized-key', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    try:
        receipt = prepare(args.homebrew_ipk, args.dropbear, args.authorized_key, args.out)
    except (ValueError, OSError, tarfile.TarError, EOFError) as exc:
        parser.exit(2, 'Preparation refused: ' + str(exc) + '\n')
    print('Prepared %d pinned/local files. No TV contacted; follow PERSISTENCE.md.' % len(receipt['files']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
