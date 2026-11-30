# Provenance and separation

Maintainer: James McVay, personal GitHub namespace `jameshmcvay`.

The root mechanism comes from the owner's original CX VENC investigation. This
standalone package is derived primarily from the guarded app worker in the public
ARC repository at commit `d3fa9c25b038f520a596a25715f4fea8e7e1356a`:

- `app/service/app_worker.py`
  SHA-256 `0c5c939c66ebcd3437291732a2bdbb3e3005545b39322ea04e6454637511d90d`.
- Earlier reference: `rig/probes/rootrun.py`
  SHA-256 `ffff2e1556200a833e467ebf563776f536bdd02a27a354918f2ceb5e2302dfbe`.

Original workspaces and their scripts were read only. This repository contains new
copies/adaptations, not symlinks into those workspaces. No vendor firmware, patched
libraries, DSP payloads, private captures or credentials are included.

Retained: platform/firmware identities, mapping constants, kernel fingerprints,
random own-task/rename proof, eight-field credential checks and bounded coherency
loop. New standalone behavior includes explicit host targeting, pinned-host-key
transport, direct argv execution, opt-in chroot, interactive shell, clean command
environment, read deadlines and a dedicated advisory lock. Audio activation code
and the legacy command daemon are omitted.

These adaptations require independent hardware acceptance. The original working
root chain is evidence for the mechanism, not proof every new package path works.
No CVE identifier, vendor endorsement or broader model support is asserted.

## Persistent SSH baseline

The original `lg-cx-ssh-persistence/startup.sh` is copied byte-for-byte to
`persistence/startup.sh`. Its SHA-256 matches the historical post-power-cycle
record. `persistence/baseline.json` retains the dependency pins;
`persistence/evidence/source-hashes.json` indexes the 14 original recovery files.
Raw captures, machine identifiers and private keys remain in the private NAS
backup. The original recovery folder is unchanged.

Homebrew Channel and its Dropbear binary are external dependencies, not bundled
source or binaries in this repository. The new offline preparer packages only
explicitly supplied, hash-matching inputs; it does not execute them. The
provisioning sequence and recovery boundaries are reconstructed from the saved
installation evidence, with unrecorded automation deliberately not invented.
