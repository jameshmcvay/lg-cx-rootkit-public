# Persistent SSH recovery and change ownership

This is a recovery policy for the historically provisioned CX, not an automatic
uninstaller. Keep the working connection open while diagnosing a new failure.
Do not uninstall Homebrew Channel while relying on its root boot callback.

## Preserve before changing

Keep private copies of the Homebrew IPK, matching Dropbear, startup script,
LS2 service/role/manifest/permission files, authorized keys and SSH host keys.
Record file hashes, ownership/modes, absent files and which controller owns each
startup addition. Never commit host private keys, client private keys or raw
household captures. Preserve the original root access separately from audio
activation: a DTS failure need not justify modifying SSH.

The original owner's evidence and recovery backups are retained privately;
they are not downloadable dependencies or recovery backups for another TV.
`persistence/evidence/source-hashes.json` identifies those original files without
publishing their contents. The source baseline is now also in this Git repo.

## Diagnose the right layer

- **Network unavailable:** this alone does not prove root/persistence failed.
  The recorded software reboot lost Wi-Fi; an owner power cycle restored it.
  Its cause was not established. Do not alter boot provisioning to fix an
  unproven networking fault.
- **Port 22 present but login rejected:** check the chosen client key and pinned
  host identity through trusted access. Do not turn off host-key checks, enable
  password login or regenerate host keys merely to silence an error.
- **Root SSH works but Plx/startup enhancements fail:** preserve SSH. Diagnose
  the separate coordinator/controller receipt and service-role state.
- **SSH baseline refuses startup:** inspect binary hash, file ownership, key
  presence, PID and process identity. A changed binary or live unrelated PID is
  not permission to remove the guard. Stop repeated automatic attempts.

## Rollback order

1. Establish another verified root-access path before disabling the one in use.
   The original temporary-root route depends on Developer Mode access, which is
   absent on the provisioned owner TV; it is not an always-available fallback.
2. Uninstall later Plx companions using their own guarded uninstallers, in the
   reverse order of their modifications. Preserve preference/receipt backups.
   Their exact-file checks must refuse unrelated subsequent edits; do not force
   an older saved script over a newer live one.
3. Restore only files matching the operation's recorded installed bytes, using
   the actual pre-change backup and original ownership/modes. The SSH-only
   baseline is not the pre-install backup for every future configuration.
4. Homebrew elevation, callback removal and Developer Mode restoration require
   version-matched procedures and a viable alternate access path. This archive
   does not contain a tested full reversal of all those steps, so it supplies
   no speculative remove-everything command.

Reinstalling Developer Mode on the owner's directory-marker setup previously
conflicted with its token-file expectations. Do not delete that marker or
reinstall the app as a routine troubleshooting step. Homebrew updates must also
preserve the custom startup: its default startup and settings toggles do not
represent this narrower SSH-only policy.
