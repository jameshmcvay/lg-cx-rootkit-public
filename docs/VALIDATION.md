# Validation status — 27 September 2026

Initial standalone package; owner-authorised TV tests completed for the bounded
operations below. No public remote has been created for this package yet.

## Offline checks

All 41 tests passed on macOS with Python 3.9.6 and Python 3.14.6. The TV worker
also passed a legacy Python grammar parse. The source package contains no
symlinks or firmware, and its two recorded upstream source hashes were verified.

The Python 3 unittest suite covers:

- Explicit target/key validation and strict host-key defaults; first-use/RSA opt-ins.
- Host CLI parsing, shell-free argument transport and returned SSH exit status.
- Exact firmware/model/build guards and all eight credential fields.
- Narrow credential writes, reserved-byte preservation and out-of-range refusal.
- Task-list closure, unique match, rename proof and changed-pointer rejection.
- Audit/check no-write paths, bounded failed root proof and no exec before proof.
- Root-command environment sanitisation, explicit chroot and advisory lock safety.

The tests mock physical access and privilege changes. They do not emulate the
kernel, cache coherency, SSH server or full process/namespace lifecycle. Legacy
grammar parsing is not equivalent to execution under Python 2.7. There is no
host-side Python 2.7 test-suite run. The worker itself ran successfully on the TV's
Python 2.7.15 during the hardware checks below.

## Hardware results — 27 September 2026

Tested source commit: `8836f5e`. Host: Python 3.14.6 / OpenSSH.
TV: OLED55CX6LA, firmware 04.64.00, kernel 4.4.84-219.jcl4tvmr.6,
32-bit Python 2.7.15. TV uptime was 155.53 seconds at baseline; no reboot was
performed by this test. All five kernel fingerprints matched their stock values.

| Operation | Observed result |
| --- | --- |
| Strict SSH check before host-key enrolment | Refused; no TV worker ran |
| Explicit first-use enrolment + `check` | `SUPPORTED_PLATFORM`, UID5934/GID5000 |
| `audit` | `READ_ONLY_AUDIT_PASS`, own-task rename and eight-field identity verified, no credential writes |
| `prove` | `EPHEMERAL_ROOT_PROVEN`, UID/EUID0 on attempt 1, then exited |
| `run -- /usr/bin/id` | UID0/GID0, exit 0 |
| `run -- /bin/sh -c 'exit 7'` | Host exit status 7 |
| `run --system -- /usr/bin/id` | System chroot succeeded, UID0/GID0, exit 0 |
| Separate ordinary SSH afterwards | Still UID5934/GID5000 |
| Cleanup checks | Empty prisoner-owned mode0600 lock; no legacy root socket or visible cxra/cxrb/cxrk/rootd process |

The TV remained SSH-responsive at uptime 304.75 seconds. No firmware/audio
activation, registry regeneration, reboot or persistent-root installation was
performed. First-use enrolment added the host key to the computer's known-hosts
file. These are observed command results, not a full filesystem-diff or playback
test.

### Shell follow-up — source commit `2a1672f`

The owner explicitly approved testing both shell modes with only `id`, `pwd`
and `exit`. The initial SSH `-tt` attempt failed with
`PTY allocation request failed on channel 0`. Read-only inspection found
`/dev/ptmx` absent from the Developer Mode filesystem view. No device nodes or
mounts were changed. The launcher was corrected to use SSH `-T`, retaining
interactive stdin without requesting a remote terminal; all 41 offline tests
passed again on Python 3.9.6 and 3.14.6.

| Operation | Observed result |
| --- | --- |
| `shell`, then `id`, `pwd`, `exit` | UID0/GID0, directory `/media/developer`, exit 0 |
| `shell --system`, same three commands | UID0/GID0, directory `/`, exit 0 |
| Separate ordinary SSH afterwards | UID5934/GID5000, responsive at uptime 587.19 seconds |
| Cleanup checks | Empty mode0600 lock, no legacy root socket or visible cxra/cxrb/cxrk/rootd process |

Both shells emitted the expected “job control turned off” warning. This validates
line-oriented command input, not full terminal/job-control support. The TV worker
was unchanged from the initial hardware test; only host transport and its tests
were corrected. No audio, firmware, device-node or mount changes were performed.

**Pending:** a repeat after an authorised reboot and the owner's confirmation of
ordinary viewing. These successful tests do not establish broader firmware/model
support or qualify full-screen terminal applications.

## Full owner-assisted hardware acceptance checklist

Use the qualified TV with ordinary stock operation confirmed, no concurrent root
workers, and playback stopped. Each step is conditional on the previous result:

1. Establish the SSH host key through trusted access. Run `check`; confirm exact
   identity and no physical-memory access.
2. Run `audit`; require `READ_ONLY_AUDIT_PASS`, own-task rename proof and all
   credential checks. On refusal, stop rather than retrying.
3. Run `prove`; require `EPHEMERAL_ROOT_PROVEN` and UID/EUID zero before it exits.
4. Run `/usr/bin/id` through `run`; compare with a separate ordinary Developer Mode
   SSH session, which should remain unprivileged.
5. Run `/bin/sh -c 'exit 7'`; confirm the host command exits with status 7.
6. Open and exit `shell`, then `shell --system`; check `id`/`pwd` and filesystem view.
   Do not change firmware, mounts, credentials of other processes or audio services.
7. Check no daemon/socket was installed and no root command was left running.
   Only the documented empty `/tmp/lg-cx-rootkit.lock` file should be newly retained
   by the rootkit itself. Normal OS/SSH logging may have changed independently.
8. Confirm ordinary TV operation, then repeat the basic check/audit/prove sequence
   after a confirmed reboot if the owner authorises it.

Record sanitized results and exact source commit before marking the standalone
package hardware-tested or publishing it as ready for others to use.
