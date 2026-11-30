# From initial root to persistent maintenance access

Qualified historical setup: OLED55CX6LA / O20B0 / firmware 04.64.00. This guide
consolidates the owner's existing installation record; it does not claim a new
end-to-end installer has been tested. No TV was contacted for this consolidation.

## Three separate layers

1. **Initial access:** `rootkit.py` obtains temporary root through an already
   working Developer Mode connection. Its original firmware guards and command
   behaviour are unchanged. The [root research](https://github.com/jameshmcvay/lg-venc-root)
   is background, not a replacement provisioning guide.
2. **Persistence:** Homebrew Channel's elevated service and boot activity start
   key-only Dropbear. Root SSH then works independently of Developer Mode. There
   is no need to rerun the temporary-root tool for each maintenance connection.
3. **Optional enhancements:** the [public DTS kit](https://github.com/jameshmcvay/lg-cx-dts-passthrough-public)
   supplies source for locally reconstructed audio assets and temporary
   activation. The separate Plx CX Enhanced project (public export still in preparation)
   supplies the app and startup coordinator. Its controllers extend the existing
   SSH startup with guarded hooks; they do not establish this base SSH setup.

## Dependencies and ownership

| Item | Historical source / role |
| --- | --- |
| Initial Developer Mode access | Owner-configured SSH as `prisoner`, port 9922; rootkit does not enrol it |
| Homebrew Channel 0.7.3 IPK | Owner-preserved package, pinned by `persistence/baseline.json`; not bundled in Git |
| `elevate-service` | Script supplied by that Homebrew package; use its version-matched service registration rather than hand-written LS2 roles |
| Dropbear 2022.83 | `bin/dropbear` from the installed Homebrew service, matching the recorded SHA-256 |
| Root client key | Owner-generated key pair; only its public key belongs on the TV |
| Dropbear host keys | TV-generated identity under `/var/lib/webosbrew/sshd`; preserve privately across upgrades |
| Startup callback | `org.webosbrew.hbchannel.service.autostart`, owned by Homebrew Channel |
| SSH-only startup | Exact historical file at `persistence/startup.sh` |
| Later Plx startup extensions | Plx's `tools/cx-remote/startup_patch.py` and `tools/tv-enhancements/install.py`; maintain them there |

The [official dependency guide](DEPENDENCIES.md) identifies the verified v0.7.3
download and its matching bundled Dropbear. The preparer checks both pins; do not
substitute another release or bypass the hashes. Verify source/provenance before running any package's elevation script.

## Recorded provisioning sequence

This is the order reconstructed from the installation and validation records.
It intentionally does not invent missing commands or automatically perform
irreversible steps. Read [recovery](PERSISTENCE-RECOVERY.md) first.

1. Establish initial root and record exact model/firmware. Preserve the current
   Developer Mode access until independent root SSH is known to work.
2. Back up existing Homebrew startup, authorized keys, host keys and affected LS2
   definitions, roles, manifests and permissions privately, preserving ownership
   and modes. Record absent files as absent. The historical snapshot was under
   `/var/lib/lg-cx-ssh-backup-20261012`; that name is evidence, not a new backup target.
3. Install the pinned Homebrew Channel package. Use its supplied `elevate-service`
   under established root access. The recorded service changed from the system
   JS runner to Homebrew's own `run-js-service`, with its supplied role/permission
   changes. Its privileged API remains available to other homebrew applications;
   key-only SSH does not restrict that separate service surface.
4. Provision the matching Dropbear at `/var/lib/webosbrew/sshd/dropbear`. Install
   the owner's public key in `/home/root/.ssh/authorized_keys` without discarding
   existing authorized keys. The startup enforces root ownership, directory mode
   0700 and key-file mode 0600. Preserve existing host keys; `-R` generates missing
   host keys when Dropbear starts.
5. Install the SSH-only startup **only on a fresh, reviewed base setup** with its
   previous content backed up. Start it and prove a separate key-authenticated
   root connection on port 22; verify password authentication is not offered.
   Existing Plx installations already have extended startup scripts: never
   replace those with this baseline. A missing or unexpected PID/binary is a
   reason to inspect the failure, not bypass the startup checks.
6. Register/verify Homebrew's own persistent activity through the matching
   Homebrew service. The preserved response shows successful registration and
   an activity of type continuous/foreground/persist. The service owns the
   trigger and callback. This repository does not reconstruct a guessed raw
   ActivityManager request from a response log.
7. Only after independent SSH and recovery are established, address Developer
   Mode app preservation. In the historical setup Developer Mode was removed
   through `appInstallService`, while `/var/luna/preferences/devmode_enabled`
   remained a **directory**. The stock firmware `devmode.sh` was unchanged.
   This arrangement is firmware-specific: do not blindly create/replace that
   path, remove an existing token, or reinstall Developer Mode over it. The
   record does not justify a universal one-command transition.
8. Historical acceptance included an owner power cycle: root SSH returned,
   Developer Mode was absent, the persistent activity returned, and temporary
   bootstrap files were gone. See the evidence summary. These checks need not
   be repeated on the already working owner TV for this documentation update.
9. Install optional enhancement controllers separately, using their guarded
   installers and backups. The Plx coordinator later adds the cancellable boot
   countdown and reapplies selected temporary effects.

## What persists, and what does not

Homebrew service configuration, startup code, SSH keys, installed apps and the
app-preservation arrangement live in writable TV storage. This provisioning is
**not RAM-only**. It does not replace stock firmware boot code or flash an EPK.
The original temporary-root worker still changes only its process credentials
in RAM; commands run through it can write persistent state.

DTS activation and other temporary enhancements are separate from installed-app
retention. They can need reapplication after a real reboot. Standby/Quick Start+
is not necessarily a reboot, and neither this arrangement nor the public DTS
kit establishes reliable Wi-Fi wake or USB power retention during deep standby.
