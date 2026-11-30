# Local public rootkit staging — not a release

Fresh source snapshot from private rootkit commit
`4b2992990cf1c9c34d4a7595f47d772ea6d30f22`. No private history, ignored inputs,
firmware, SSH keys, raw recovery logs or prebuilt packages were copied. There is
no remote. The offline CI job is disabled pending publication review.

Original MIT licence, notices, source attribution, dependency pins and historical
validation boundaries are retained. The root worker and SSH startup are unchanged.
`SOURCE-PROVENANCE.json` records hashes of the 21 original source files; it describes
the source snapshot, not a claim that the edited documentation has those hashes.
`EXPORT-FILES.json` records this initial export's resulting files, excluding itself.
Later changes are tracked in Git rather than rewriting historical export hashes.

Changes for this export:

- Public dependency-download guidance for the exact official Homebrew 0.7.3 IPK.
- Optional automatic reading of its pinned Dropbear during offline bundle preparation.
- Recovery wording that distinguishes private historical evidence from backups a
  new owner must create, and labels the separate Plx public-export status.
- Fresh history using a GitHub noreply identity; the private history's email addresses
  are not carried into this repository.

Offline tests cover the original helper and bundle checks plus package/hash/member
validation. A separate host-only check uses the downloaded official package and a
synthetic public-key fixture, verifies the bundle receipt and startup hash, and never
executes its contents. These are not new TV, root-exploit or provisioning tests.
The preparer remains a staging aid, not a fresh-install or full-uninstall automation.

Before publication: review this concrete export, select the public repository name,
and update public cross-links after creation. Keep the private original and recovery
backups. Do not flip their visibility or copy their ignored files. The recorded
firmware/model scope and remaining provisioning/recovery limitations still apply.

The fresh publication candidate and its current file manifest are described in
[PUBLICATION-SNAPSHOT.md](PUBLICATION-SNAPSHOT.md). Earlier export hashes remain historical.
