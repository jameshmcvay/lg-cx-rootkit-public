#!/usr/bin/env python3
"""Explicit-target SSH launcher for the LG CX temporary-root worker."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def make_request(mode, command=(), system=False):
    require(mode in ('check', 'audit', 'prove', 'run', 'shell'), 'unknown action')
    command = list(command)
    if command and command[0] == '--':
        command.pop(0)
    require(isinstance(system, bool), 'invalid system-root flag')
    require(not system or mode in ('run', 'shell'), '--system requires run or shell')
    if mode == 'run':
        require(command and command[0].startswith('/'), 'run needs an absolute executable after --')
    else:
        require(not command, 'arguments are accepted only by run')
    require(len(command) <= 128, 'too many arguments')
    require(all(isinstance(s, str) and '\x00' not in s and len(s.encode('utf-8')) <= 4096
                for s in command), 'invalid/oversized command argument')
    result = dict(mode=mode, argv=command, system=system)
    require(len(json.dumps(result).encode('utf-8')) <= 32768, 'request too large')
    return result


def ssh_command(args, request):
    require(args.host and len(args.host) <= 253 and
            re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', args.host),
            'provide one explicit IPv4 address or hostname; no discovery')
    require(1 <= args.port <= 65535, 'invalid SSH port')
    key = Path(args.key).expanduser() if args.key else None
    require(key is not None and key.is_file() and os.access(key, os.R_OK),
            'provide your existing authorized Developer Mode key using --key or TV_KEY')
    worker = ROOT / 'tv/root_worker.py'
    require(worker.is_file() and not worker.is_symlink(), 'worker missing or symlink')
    code = worker.read_bytes()
    require(len(code) <= 48000, 'worker unexpectedly large')
    encoded = base64.b64encode(code).decode('ascii')
    payload = base64.b64encode(json.dumps(request, ensure_ascii=True).encode('ascii')).decode('ascii')
    bootstrap = "import base64; exec(compile(base64.b64decode(%r), 'lg-cx-rootkit-worker', 'exec'))" % encoded
    remote = 'python -c ' + shlex.quote(bootstrap) + ' --request ' + shlex.quote(payload)
    # Known host keys are required unless the owner explicitly selects first-use enrolment.
    # accept-new rejects changed host keys; there is deliberately no 'no' option.
    # Developer Mode lacks /dev/ptmx on the tested TV and rejects SSH PTYs.
    # Keep stdin live for a line-oriented shell; never change device nodes/mounts.
    command = ['ssh', '-T',
               '-p', str(args.port), '-i', str(key.resolve()),
               '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
               '-o', 'StrictHostKeyChecking=' + ('accept-new' if args.accept_new_host_key else 'yes'),
               '-o', 'ConnectTimeout=8', '-o', 'ServerAliveInterval=15',
               '-o', 'ServerAliveCountMax=3', '-o', 'ForwardAgent=no',
               '-o', 'ClearAllForwardings=yes', '-o', 'ControlMaster=no',
               '-o', 'ControlPath=none']
    if args.known_hosts:
        kh = Path(args.known_hosts).expanduser().absolute()
        require(kh != Path('/dev/null') and kh.parent.is_dir(), 'invalid known-hosts path')
        require(not kh.exists() or kh.is_file(), 'known-hosts path must be a file')
        command += ['-o', 'UserKnownHostsFile=' + str(kh)]
    if args.legacy_rsa:
        command += ['-o', 'HostKeyAlgorithms=+ssh-rsa', '-o', 'PubkeyAcceptedKeyTypes=+ssh-rsa']
    return command + ['prisoner@' + args.host, remote]


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host', default=os.environ.get('TV_IP'), help='owned TV address or hostname')
    p.add_argument('--key', default=os.environ.get('TV_KEY'), help='existing Developer Mode private-key path')
    p.add_argument('--port', type=int, default=9922)
    p.add_argument('--known-hosts', help='optional dedicated host-key file; default is normal SSH known_hosts')
    p.add_argument('--accept-new-host-key', action='store_true', help='explicit trust-on-first-use; changed keys still refused')
    p.add_argument('--legacy-rsa', action='store_true', help='opt in to ssh-rsa compatibility for older TV SSH servers')
    actions = p.add_subparsers(dest='action', required=True)
    actions.add_parser('check', help='metadata checks only; no physical-memory access')
    actions.add_parser('audit', help='guarded physical reads; no credential writes')
    actions.add_parser('prove', help='prove temporary root, then exit')
    run = actions.add_parser('run', help='run one explicitly supplied command as temporary root')
    run.add_argument('--system', action='store_true', help='chroot to /proc/1/root before the command')
    run.add_argument('command', nargs=argparse.REMAINDER)
    shell = actions.add_parser('shell', help='interactive temporary-root shell; exit to finish')
    shell.add_argument('--system', action='store_true', help='chroot to /proc/1/root before the shell')
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    try:
        request = make_request(args.action, getattr(args, 'command', ()), getattr(args, 'system', False))
        command = ssh_command(args, request)
        return subprocess.call(command)
    except (ValueError, OSError) as error:
        p.exit(2, 'REFUSE: %s\n' % error)


if __name__ == '__main__':
    sys.exit(main())
