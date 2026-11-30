# Temporary-root helper: safety and implementation boundaries

This document describes `rootkit.py` and its temporary-root worker. Separately
provisioned persistent SSH has different storage and service effects: see
[provisioning](PERSISTENCE.md) and [recovery](PERSISTENCE-RECOVERY.md). The offline
bundle preparer makes no TV connection and does not execute its supplied inputs.

## Exact platform, not general webOS support

The package targets the tested root-chain baseline only:

- Product `OLED55CX6LA`, board `O20_DVB` (O20B0), hardware family `HE_DTV_W20O_AFABABAA`.
- Manufacturing firmware `04.64.00`, core OS release `5.6.2-21`.
- Kernel release `4.4.84-219.jcl4tvmr.6`.
- Linux, 32-bit Python process, Developer Mode uid 5934/gid 5000 with unmixed IDs.

These are hard guards, not configurable compatibility claims. Other CX variants
or firmware require a separate review and qualification. Do not patch out checks.

## Mechanism

The VENC device exposes the known physical-memory mapping weakness on this
baseline. The worker uses the inherited `init_task`, task/credential offsets and
five pinned kernel fingerprints to identify the expected memory layout. The
fingerprints permit stock values and specific previously tested volatile ARC
patch values; accepting them does not activate DTS or certify the audio stack.

Before a credential write, the worker:

1. Verifies platform metadata before loading libc or mapping physical memory.
2. Takes an advisory lock and checks for a legacy root-daemon socket or another
   visible VENC consumer. Processes hidden by permissions/races cannot be ruled out.
3. Uses fork-isolated, bounded reads; a faulted read aborts rather than supplying
   guessed bytes. Read-helper timeouts cannot recover a kernel-wide hang.
4. Derives and walks the task list, requiring it to close and contain one random
   task-name match. Renames itself again and verifies that the located task follows.
5. Checks all eight kernel identity fields and rechecks the credential pointer and
   identity immediately before the first write.
6. Writes only the 68-byte slice beginning at `cred + 4`; the reference count at
   offset zero is untouched. Identity IDs and inherited capability fields are
   updated; other bytes in that slice retain their audited values.
7. Makes at most 20 coherency attempts, requiring actual UID/EUID zero before any
   requested command runs. No success is inferred merely from a successful mmap.

Kernel credentials and offsets are inherently sensitive. Fingerprints reduce
accidental mismatch risk; they cannot prove every assumption or eliminate crashes.
Failure after a write is not a promise of no side effects. Do not keep retrying.

## Operational boundaries

- No background root service, listening socket, persistence mechanism or root SSH.
- No automatic TV reboot, audio modifications, discovery scan or firmware downloads.
- Stop other research tools first. The rootkit lock coordinates this package only,
  not all possible app/legacy workers. Start testing on a clean, idle TV.
- The root shell is intentionally powerful. Do not paste commands you do not understand.
- `--system` changes filesystem root, not mount namespace. It can expose persistent
  partitions. Root commands can write flash, delete files or start surviving processes.
- User-supplied commands are directly exec'd with a small clean environment; shell
  interpretation occurs only when explicitly requesting `/bin/sh` or `shell`.
- SSH disconnection is not proof a remote command stopped. No automatic command retry.
- One empty lock file can remain in `/tmp` after exit. It is not a service; the
  advisory lock is released when its descriptors close. A command may close inherited
  descriptors, so it is not an isolation/security boundary against arbitrary root code.

## Transport

The owner supplies the target and authorised Developer Mode key. Strict host-key
checking is the default. Optional first-use enrollment cannot establish trust on
an untrusted network. Changed keys remain refused. Never commit keys, known-hosts
files, device identities, private captures or environments to this repository.

## Recovery

If checks refuse, stop and read the reason. Do not force a different firmware or
attempt arbitrary physical writes. For a hung/misbehaving TV, use a real power
cycle; standby with Quick Start+ may retain state. Confirm ordinary stock operation
afterward. Nothing here can reverse persistent damage caused by a root command.
