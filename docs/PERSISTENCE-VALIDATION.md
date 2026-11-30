# Persistent SSH qualification

## Historical device evidence — 12 October 2026

Source: the owner's preserved `lg-cx-ssh-persistence` installation record and
logs. Target: OLED55CX6LA / O20B0 / firmware 04.64.00. Homebrew Channel 0.7.3;
Dropbear 2022.83. Exact package, server and startup hashes are in
`persistence/baseline.json`. The startup's hash matches the successful post-power-
cycle log, not merely a proposed script.

Observed:

- Root SSH worked before the reboot and after the owner's power cycle.
- The service started Dropbear on port 22 with `-R -s`; password authentication
  was not offered before or after the power cycle. Other recorded developer/
  Telnet ports (23, 9922, 9991) refused connections.
- Developer Mode was absent; the `devmode_enabled` directory and installed DTS
  app remained. The stock firmware boot script's recorded hash was unchanged.
- Homebrew's persistent activity returned. Uptime reset, temporary bootstrap
  staging disappeared, and a new Dropbear PID was observed.
- `boot_id` stayed the same on this set, so it was not used alone as reboot proof.
- Software reboot initially lost Wi-Fi; a physical power cycle restored it.
  No cause for that wireless failure was established.

Earlier failed configuration logs are retained privately. They show a PID-file
creation race. The final preserved startup waits for the PID file; its exact
bytes are the baseline verified after the power cycle. Its header still says
hardware tests are pending because that comment was written before the success.
We preserve the tested bytes rather than silently updating their recorded hash.

## Later changes and current-state limits

The recovery script is SSH-only. The 13 October record describes a later Rakuten
hook extension. Subsequent Plx startup-coordinator work has its own installation,
uninstall/reinstall and fresh-boot qualification in the Plx repository. Do not
claim the baseline hash matches today's extended startup script. No fresh TV
inspection was made for this consolidation.

The standalone temporary-root helper's September qualification in `VALIDATION.md`
remains separate. Persistence evidence does not retroactively qualify every
command/path of a later rootkit or a newly assembled installation bundle.

## Offline consolidation — 29 November 2026

- Preserve `startup.sh` byte-for-byte and verify it against the historic receipt.
- Check dependency pins and parse the shell script without executing it.
- Test the offline bundle builder with temporary fixtures, including tampered
  dependencies, unsupported public keys, existing output and partial-failure cleanup.
- Run the existing rootkit/worker test suite unchanged. The combined suite passes
  all 54 tests locally; the new CI workflow runs the same host-only fixtures.

These are host checks, not new hardware results. No TV commands, deployment,
reboot, flash write or persistence change is performed. The new bundle builder
is a host-side staging aid; automated fresh-install and full-uninstall device
qualification is not claimed. Firmware/Homebrew upgrades remain unqualified.
