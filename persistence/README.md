# Persistent root SSH — preserved CX baseline

This is the original SSH-only startup baseline installed on 12 October 2026,
not a newly designed persistence mechanism. Its exact bytes match the recorded
post-power-cycle hash. The old script comment saying reboot testing is pending
predates the successful verification; it is retained so the tested file stays
byte-identical. [Qualification](../docs/PERSISTENCE-VALIDATION.md) supersedes that
comment. Do not overwrite a newer Plx-extended startup script with this baseline.

The Homebrew Channel 0.7.3 elevated service owns the persistent ActivityManager
callback. It invokes `/var/lib/webosbrew/startup.sh`, which starts the pinned
Dropbear server as root on port 22 with password authentication disabled. The
script checks its binary hash, requires authorized keys, serialises startup and
waits for its PID file. It does not install the callback, elevate Homebrew,
change app preservation, activate DTS or install Plx.

- [Provisioning and dependency map](../docs/PERSISTENCE.md)
- [Recovery and ownership](../docs/PERSISTENCE-RECOVERY.md)
- [Historical qualification](../docs/PERSISTENCE-VALIDATION.md)
- `baseline.json`: firmware scope, paths and pinned dependency hashes.
- `evidence/source-hashes.json`: integrity index of the original private recovery
  folder. Raw logs and credentials are not copied here.

## Prepare an offline installation bundle

First obtain the [verified official dependency](../docs/DEPENDENCIES.md).
From the repository root:

```sh
mkdir -p dist
python3 persistence/prepare.py \
  --homebrew-ipk inputs/org.webosbrew.hbchannel_0.7.3_all.ipk \
  --authorized-key /absolute/path/to/your-maintenance-key.pub \
  --out dist/persistence-bundle
```

The output directory must not exist. The tool verifies the official IPK and
reads its bundled Dropbear (or checks an explicit `--dropbear` input), verifying both hashes and the preserved startup script, accepts one plain RSA or Ed25519 OpenSSH
public key (without authorized_keys options), and writes a local bundle plus a
file-hash receipt. It does not connect to a TV, execute supplied files, register
services, generate keys or install anything. Other key types are not accepted
by this preparation tool, regardless of Dropbear's broader capabilities.

The bundle is a staging aid for the documented installation sequence, **not an
automatic installer**. Host checks qualify bundle construction only. Keep bundles
and host keys out of Git; never put a private SSH key into the bundle. Firmware
updates and Homebrew upgrades require a separate compatibility review.
