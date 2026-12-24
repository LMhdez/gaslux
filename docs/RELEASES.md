# Release, signing and GitHub Pages

This document describes the intended release design. It is not evidence that release automation is
installed or that either channel has been published.

| Channel | WPF version | Intended release tag | Pages directory | Intended retention |
|---|---|---|---|---|
| `dev` | `dev_<sha7>` | `<sha7>` | `/dev` | Three newest SHA prereleases |
| `main` | `mainRelease.version` | `mainRelease.version` | `/main` | Every stable release |

The design keeps generated files in separate channel directories on `gh-pages`.

## Release-automation status at the audited main ref

At `main` commit
[`e4095d4bcc4238fe0c82618256757f93ed21447c`](https://github.com/LMhdez/gaslux/commit/e4095d4bcc4238fe0c82618256757f93ed21447c)
(checked 2026-12-24 13:01 UTC), `.github/workflows/ci.yml` is absent. The seven workflows present
there are `bootstrap-libertix.yml`, `gaslux-agent-clock.yml`,
`gaslux-agent-feature-factory.yml`, `gaslux-agent-integrator.yml`,
`gaslux-agent-lifecycle-research.yml`, `gaslux-dev-promotion-readiness.yml` and
`gaslux-vm-matrix.yml`; none implements the release/publishing sequence described below.
[`UPSTREAM-SOURCE.md`](../UPSTREAM-SOURCE.md) also records that upstream release workflows were
intentionally not copied. These observations concern that `main` ref, not the current `dev` tree.

That tree includes local metadata generation/signing utilities and ISO build scripts under
`iso-tools/`, but its workflows do not assemble a release pipeline to build and package the
application and ISOs, sign metadata, create GitHub Releases/tags, update `gh-pages`, or request
a Pages deployment. `generate-release-metadata.py` consumes caller-supplied ISO/WPF files and
writes unsigned JSON; it has no dry-run mode. `prepare-support-artifacts.py` verifies and copies
the four pinned runtime support files, not a release candidate. The ISO builder invokes Docker with
`--privileged` and copies generated ISOs into the file pool, so it is not an unprivileged dry run.
No WPF release-archive packaging command was identified in the audited tree.

At that checkout, the only `.zip` found was `auto_tests/app/filepool/aria2-64.zip`; there was no WPF
release archive or BIOS/UEFI installer ISO to validate. A read-only check of the GitHub Releases and
tags APIs at the time above returned none. Without those release inputs and a defined non-privileged
build/package path, the audit did not establish a safe end-to-end dry run. Do not treat the target
design or local utilities as a live release pipeline.

At the audited `main` ref, no publishing workflow was identified. The signing secret's presence and
Pages/repository workflow settings were not checked; no end-to-end build, artifact-signature,
release-upload or Pages-deployment evidence was produced. Do not create credentials, tags or
releases as part of validating this document.

## Maintainer configuration

[`release-config.json`](../release-config.json) is the only hand-maintained release input. Its
`mainRelease` section supplies the stable version, title and notes. A dev build ignores those three
values. Its `distributions` section is shared by both channels and contains the public presentation
metadata plus the official external ISO URL, filename, SHA-256 and byte size.

The file is validated against
[`schemas/release-config.schema.json`](../schemas/release-config.schema.json). Distribution IDs are
unique, external URLs use HTTPS, hashes are lowercase SHA-256 values, and the stable version is a
plain release number such as `0.1` or `0.1.0`.

## Intended publishing sequence (not implemented on the audited main ref)

An eventual publisher for pushes to `dev` or `main` would need to perform these steps:

1. Resolve the channel, release tag and WPF informational version.
2. Run source-quality, Python, PowerShell and C# tests and build `Libertix.exe`.
3. Rebuild and verify the generic BIOS and UEFI mini-ISO images.
4. Package the WPF output and verify the pinned aria2, ext4 and GRUB4DOS support files against
   `Scripts/config/Libertix.Artifacts.json`.
5. Generate `catalog.json` and `releases.json` from the one configuration and the built artifacts.
6. Sign both JSON files with RSA/SHA-256 and verify that the private key matches the public key
   embedded in Libertix.
7. Publish only `Libertix-<version-or-sha7>.zip` and both mini-ISO files in a GitHub Release.
8. Commit the JSON/signature files and the four runtime support files to only the selected channel
   on `gh-pages`, then request a GitHub Pages build. Every published SHA-256 is stored once in the
   signed catalogue.

It must make dev reruns safe and refuse a stable publication if its tag already exists. No workflow
in the audited `main` tree enforces these requirements.

## Setup gates for a future publisher

Before enabling a publisher, provision and verify an Actions repository secret named
`LIBERTIX_SIGNING_PRIVATE_KEY` whose value is the complete PEM RSA private key matching
`Scripts/config/Libertix.CatalogPublicKey.xml`. Never add the private key to Git, workflow artifacts,
Pages or release assets. This secret was not inspected.

GitHub Pages must use `Deploy from a branch`, branch `gh-pages`, directory `/ (root)`. A publisher
would need `contents: write` to update that branch and `pages: write` to request a deployment, with
repository workflow permissions allowing the required writes. These settings were not inspected.

## Client-side runtime protocol

A stamped dev executable is designed to read
`https://ekimiateam.github.io/libertix/dev/catalog.json`, verify its signature and download its
mini-ISO from the release tagged with its SHA. It does not fetch `releases.json` and never blocks
because a newer dev commit exists. This client behavior does not establish that a publisher or
matching online release currently exists.

The intended Pages channels contain `aria2-64.zip`, `ext4-win-driver.exe`, `grldr` and `grldr.mbr`.
Libertix verifies each support file against the SHA-256 embedded in its versioned artifact catalogue
before using it. Support files are not intended to be attached to GitHub Releases.

A stable executable is designed to first download and verify `/main/releases.json` and its
signature. It starts only when `latest.version` exactly matches its embedded version. Otherwise it
shows a translated blocking message and offers to open the current GitHub Release. It then verifies
the signed main distribution catalogue before trusting any URL or checksum.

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
