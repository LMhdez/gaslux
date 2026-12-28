# Release, signing and GitHub Pages workflow

Libertix publishes two independent channels from one repository and one configuration file.

| Branch | WPF version | Release tag | Pages directory | Retention |
|---|---|---|---|---|
| `dev` | `dev_<sha7>` | `<sha7>` | `/dev` | Immutable commit-tagged release |
| `main` | `mainRelease.version` | `mainRelease.version` | `/main` | Every stable release |

The channels never share generated files. A `dev` workflow changes only the `dev/` directory on
`gh-pages`; a `main` workflow changes only `main/`.

## Maintainer configuration

[`release-config.json`](../release-config.json) is the only hand-maintained release input. Its
`mainRelease` section supplies the stable version, title and notes. A dev build ignores those three
values. Its `distributions` section is shared by both channels and contains the public presentation
metadata plus the official external ISO URL, filename, SHA-256 and byte size.

The file is validated against
[`schemas/release-config.schema.json`](../schemas/release-config.schema.json). Distribution IDs are
unique, external URLs use HTTPS, hashes are lowercase SHA-256 values, and the stable version is a
plain release number such as `0.1` or `0.1.0`.

## Automated workflow

Dispatch [the release workflow](../.github/workflows/gaslux-release-metadata.yml)
from `main` after the applicable independent approvals. Select `dev` for the
commit-tagged development release or `main` for the approved stable version.
Windows and Linux runners build from the same exact Git revision. The ISO job reads
the embedded full revision from both images. The Windows job runs VSTest and the
PowerShell 5.1 safety contracts and verifies the standalone archive layout.

The protected publication job verifies the ISO hashes and pinned support files,
generates both metadata documents and signs them with the existing catalogue
authority. The repository-scoped Publisher app uploads the three executable assets.
The job checks the exact tag target and GitHub's SHA-256 for each asset before writing
signed metadata and support files to the selected Pages channel. Publication requires
the served catalogue and its detached signature to match the staged bytes.

If publication stops after an upload, rerun the failed job while its original build
artifacts are retained. The job checks each existing asset before resuming the draft,
or verifies the existing release before retrying Pages. It rejects conflicting bytes,
a tag pointing to another revision, or replacement of a newer channel. A new stable
release requires an approved version change in `release-config.json`.

## Required repository setup

Configure `LIBERTIX_SIGNING_PRIVATE_KEY` in the existing main-only
`gaslux-main-publisher` environment. It must match
`Scripts/config/Libertix.CatalogPublicKey.xml`. Keep the private key out of Git,
workflow artifacts, Pages and release assets. The configured Publisher app needs its
existing repository-scoped contents write permission.

Configure GitHub Pages to deploy from the root of `gh-pages`. The branch must exist
to select it in Pages settings. The Owner can initialize that branch as part of the
first approved publication. Following a production publication, execute the independent
protected lifecycle gate for the same source revision before recording operational
acceptance.

## Runtime behavior

A stamped dev executable reads `https://lmhdez.github.io/gaslux/dev/catalog.json`, verifies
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
