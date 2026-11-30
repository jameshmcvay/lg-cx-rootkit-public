> **Local public staging export — not published.** No remote is configured.
> See [PUBLIC-EXPORT.md](PUBLIC-EXPORT.md) for scope and validation.

# lg-cx-rootkit

Source-only **initial root access and persistent SSH provisioning material** for
an owner-accessible LG CX.

- **Initial access:** the guarded temporary-root helper starts from a working
  Developer Mode SSH connection. It needs no firmware extraction, DTS payloads,
  compiler, app installation or background root daemon.
- **Persistent access:** the preserved, power-cycle-verified SSH baseline uses
  Homebrew Channel's elevated boot service and key-only Dropbear. It supports
  maintenance without ongoing Developer Mode on the recorded owner setup.
  Start with [dependency inputs](docs/DEPENDENCIES.md), [persistence](persistence/README.md), the
  [provisioning sequence](docs/PERSISTENCE.md) and [recovery](docs/PERSISTENCE-RECOVERY.md).
  The offline bundle preparer does not install anything or contact the TV.

**Target baseline: LG OLED55CX6LA / O20B0 (`O20_DVB`) / firmware 04.64.00 only.**
Other models/builds are refused. There is no `--force` or offset override.

**Status: standalone read-only audit, temporary-root proof and one-shot commands
passed on the owner's TV on 27 September 2026**, including system chroot,
exit-status propagation and both line-oriented root shell modes. A repeat-after-
reboot test remains pending. See [the exact validation record](docs/VALIDATION.md);
this is not broader model qualification.

## Initial-access prerequisites

- Your own/explicitly authorised TV matching the exact baseline above.
- Developer Mode enabled, with SSH access as `prisoner` on port **9922** already
  working. Supply your existing authorised private key; this repo does not obtain
  keys, enable Developer Mode or bypass its enrolment.
- A macOS/Linux host with **Python 3.9+** and OpenSSH. No pip packages needed.
- The TV's existing **32-bit Python 2.7**, glibc and VENC device. The worker refuses
  the wrong architecture, user identity, firmware or kernel build.
- A trusted LAN. Never expose Developer Mode SSH to the Internet.

Keep keys outside this repository. If a key is passphrase-protected, load it into
your local SSH agent first; the launcher uses batch authentication and does not
forward the agent to the TV.

## Temporary-root quick start

From this repository's directory:

```sh
export TV_IP=192.0.2.10                  # replace with your TV's address
export TV_KEY=/absolute/path/to/your/developer-mode-key

# Metadata only: no physical-memory reads or credential writes.
python3 rootkit.py --legacy-rsa check

# Guarded physical-memory reads, but no credential writes.
python3 rootkit.py --legacy-rsa audit

# Obtain root for this worker, print proof, then exit.
python3 rootkit.py --legacy-rsa prove

# One command; the command's exit status is returned through SSH.
python3 rootkit.py --legacy-rsa run -- /usr/bin/id

# Root shell in the real filesystem rather than the Developer Mode chroot.
python3 rootkit.py --legacy-rsa shell --system
```

`192.0.2.10` is documentation-only, not an actual TV address. The target must be
explicit; there is no subnet scan or automatic discovery. `--host` and `--key`
can be used instead of environment variables.

### SSH host keys

The default is **strict host-key checking** using normal SSH known-hosts storage.
If this is a first connection, establish trust through your existing SSH setup,
or explicitly opt into trust-on-first-use on a trusted LAN:

```sh
python3 rootkit.py --legacy-rsa --accept-new-host-key check
```

That accepts a new key, **not a changed key**, and writes it to your host's
known-hosts file. It does not independently prove the TV's identity. If you have
a trusted fingerprint, verify it independently. `--known-hosts /path/to/file`
selects a dedicated file. There is no option to disable host-key checking.

`--legacy-rsa` opts into the older `ssh-rsa` algorithms used by the tested TV's
SSH setup. Omit it if your server negotiates modern algorithms. This is an SSH
compatibility option, not permission to bypass firmware guards.

## Commands and scope

| Action | What it does |
| --- | --- |
| `check` | Reads platform metadata and checks the expected unprivileged identity; no VENC mapping |
| `audit` | Also checks kernel fingerprints and proves which task/credential belongs to this worker; physical reads only |
| `prove` | Applies the bounded temporary credential patch, verifies root and exits |
| `run -- /absolute/program args...` | Obtains root, then directly execs that program; no implicit shell |
| `shell` | Obtains root and execs an interactive `/bin/sh` |

For `run` or `shell`, add `--system` **before** the command separator to chroot to
`/proc/1/root`. Without it, root remains inside the Developer Mode filesystem view.
Chroot does **not** join PID 1's mount namespace; do not assume every live service
sees the same mounts.

If you deliberately want shell syntax, request a shell explicitly:

```sh
python3 rootkit.py --legacy-rsa run --system -- /bin/sh -c 'id; pwd'
```

The shell is line-oriented: Developer Mode on the tested TV rejects SSH PTY
allocation. Type a command and press Enter; full-screen programs and terminal job
control are not supported. A “no job control” warning is expected. The tool does
not create terminal devices or change mounts to work around this limitation.

Exit the shell normally when finished. `prove` does not change a pre-existing SSH
session or make future sessions root. Each new invocation obtains root separately.
Never blindly retry after an error or launch several root tools simultaneously.

## What the temporary-root commands change on the TV?

The launcher sends the small worker as code to the TV's existing Python; it does
not stage scripts or install a service. `audit`/`prove`/`run`/`shell` may create one
mode-0600 advisory lock file, `/tmp/lg-cx-rootkit.lock`. Audit performs no physical
writes. Root modes change only the worker's credential fields in kernel RAM.

The temporary-root helper does not patch audio, reload DSP firmware, regenerate the GStreamer
registry, alter boot configuration, mount/remount partitions, or set up root SSH.
**Commands you run as root can still make permanent changes.** Background children
you deliberately start may outlive the command. The tool cannot undo those actions.

The root worker's privileges end with that process and its descendants. Rebooting
clears the volatile state, but standby/Quick Start+ is not necessarily a cold boot.
Stop on freezes or failed guards. A wall-socket power cycle may be required.

Read [safety and implementation boundaries](docs/SAFETY.md) before using root modes.

## Development and qualification

```sh
python3 -B -m unittest discover -s tests -v
```

Tests mock the kernel/root operations and use temporary local fixtures. They do
not connect to a TV. See [validation and the hardware acceptance checklist](docs/VALIDATION.md)
and [source provenance](docs/PROVENANCE.md).

The persistence baseline's October power-cycle evidence is documented separately
in [persistence validation](docs/PERSISTENCE-VALIDATION.md). The November expansion
preserves that evidence and tests bundle preparation locally; it does not claim
new TV testing or a fully automated installer.

This is a separate root-access project, not DTS support. For the working ARC product,
see [lg-cx-dts-passthrough-public](https://github.com/jameshmcvay/lg-cx-dts-passthrough-public).

## Licence

[MIT](LICENSE). No vendor firmware is included.
