# Obtain the pinned persistence dependencies

The [official Homebrew Channel v0.7.3 release](https://github.com/webosbrew/webos-homebrew-channel/releases/tag/v0.7.3)
provides both required binary inputs in one IPK. Its availability and exact hashes
were checked on 29 November 2026; future availability is not guaranteed.

Download `org.webosbrew.hbchannel_0.7.3_all.ipk` from that release into this
checkout's ignored `inputs/` directory (create it first). Do not commit the package.
Expected size: **1,699,858 bytes**. Expected SHA-256:

```text
d10bf3c753551d7c72fb7a92b20fcd2317e502a220ac668ba8e76f6ea78b363c
```

The package's `usr/palm/services/org.webosbrew.hbchannel.service/bin/dropbear`
matches the preserved server pin:

```text
8f5b03abd1075b843eba4b204de380cd30f7cb2940090f7c13276b54aab70f20
```

The official package also contains the version-matched `elevate-service` script.
Do not substitute the latest Homebrew release, a similarly named download or an
unverified Dropbear. These dependencies retain their own licences and notices;
the rootkit's MIT licence does not relicense them.

## Prepare without manually extracting a binary

Supply your own existing RSA or Ed25519 **public** key. Keep its private half
outside this checkout. With the package downloaded:

```sh
mkdir -p dist
python3 -B persistence/prepare.py \
  --homebrew-ipk inputs/org.webosbrew.hbchannel_0.7.3_all.ipk \
  --authorized-key /absolute/path/to/your-maintenance-key.pub \
  --out dist/persistence-bundle
```

The output must not exist. The preparer verifies the whole IPK before parsing it,
reads only the exact regular Dropbear member into memory, and checks its hash.
It never uses general archive extraction, runs package scripts, contacts a TV,
registers services or installs anything. The existing bundle builder also verifies
the unchanged SSH startup, validates the supplied public key, strips its comment,
and writes a private-permission bundle with a file-hash receipt.

An explicitly supplied `--dropbear /path/to/dropbear` remains supported and must
match the same pin. Both routes produce the same bundle for the same inputs.

Read [provisioning](PERSISTENCE.md) and [recovery](PERSISTENCE-RECOVERY.md) before
using the result. This is an offline staging aid, not an automatic installer.
The documented TV provisioning includes persistent writes and is not RAM-only.
