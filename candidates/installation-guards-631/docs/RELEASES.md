# Release metadata and publication status

This repository contains offline release-metadata generation and signing tools, plus runtime code
that verifies signed metadata. It does not currently contain an automated release-publishing
workflow. The channel model below describes generator/runtime contracts, not active publication.

| Metadata channel | Generated WPF version | Metadata tag | Expected runtime path |
|---|---|---|---|
| `dev` | `dev_<sha7>` | `<sha7>` | `/dev` |
| `main` | `mainRelease.version` | `mainRelease.version` | `/main` |

The generator keeps the two channels' metadata distinct. This does not mean either channel is
currently deployed from this repository.

## Maintainer configuration

[`release-config.json`](../release-config.json) is the only hand-maintained release input. Its
`mainRelease` section supplies the stable version, title and notes. A dev build ignores those three
values. Its `distributions` section is shared by both channels and contains the public presentation
metadata plus the official external ISO URL, filename, SHA-256 and byte size.

The file is validated against
[`schemas/release-config.schema.json`](../schemas/release-config.schema.json). Distribution IDs are
unique, external URLs use HTTPS, hashes are lowercase SHA-256 values, and the stable version is a
plain release number such as `0.1` or `0.1.0`.

## Current automation status

No automated release-publishing workflow is present in this repository. The local scripts generate
or sign metadata; they do not publish it. In particular, no workflow here builds and stamps the
application, creates GitHub Releases, updates a Pages branch or enforces stable-tag immutability.
Do not treat the scripts, runtime URLs, fixture files or this channel table as proof that those
release gates have been implemented or run.

## Inherited runtime behavior

The following describes the existing Libertix runtime contract, not a claim that this repository
publishes its metadata or artifacts:

A stamped dev executable reads `https://ekimiateam.github.io/libertix/dev/catalog.json`, verifies
its signature and downloads its mini-ISO from the release tagged with its SHA. It does not fetch
`releases.json` and never blocks because a newer dev commit exists.

Both Pages channels also contain `aria2-64.zip`, `ext4-win-driver.exe`, `grldr` and `grldr.mbr`.
Libertix verifies each support file against the SHA-256 embedded in its versioned artifact catalogue
before using it. Support files are deliberately not attached to GitHub Releases.

A stable executable first downloads and verifies `/main/releases.json` and its signature. It starts
only when `latest.version` exactly matches its embedded version. Otherwise it shows a translated
blocking message and offers to open the current GitHub Release. It then verifies the signed main
distribution catalogue before trusting any URL or checksum.

## Local metadata checks

The local private key is intentionally outside version control. When it is available, metadata can
be generated and signed with:

```bash
uv run --project auto_tests --frozen python iso-tools/generate-release-metadata.py \
  --channel dev \
  --tag "$(git rev-parse --short=7 HEAD)" \
  --commit "$(git rev-parse HEAD)" \
  --bios-iso libertix-installer-bios.iso \
  --uefi-iso libertix-installer-uefi.iso \
  --wpf-zip path/to/Libertix-<version-or-sha7>.zip \
  --aria2-archive auto_tests/app/filepool/aria2-64.zip \
  --ext4-driver auto_tests/app/filepool/ext4-win-driver.exe \
  --grub4dos-loader auto_tests/app/filepool/grldr \
  --grub4dos-mbr auto_tests/app/filepool/grldr.mbr \
  --output-dir .work/release-metadata

uv run --project auto_tests --frozen python iso-tools/sign-release-metadata.py \
  --private-key /secure/path/catalog-signing-private.pem \
  .work/release-metadata/catalog.json \
  .work/release-metadata/releases.json
```

Generated metadata and private keys must remain outside commits.
