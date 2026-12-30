# Release, signing and GitHub Pages workflow

GASLUX publishes two independent channels from one repository and one configuration file.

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
The job checks the exact tag target and GitHub's SHA-256 for each asset before
uploading the `gaslux-pages-stage-<tag>` bundle, which includes the release identity.

If publication stops after an upload, rerun the failed job while its original build
artifacts are retained. The job checks each existing asset before resuming the draft,
or verifies the existing release before preparing the Pages bundle again. It rejects
conflicting bytes or a tag pointing to another revision. A new stable release requires
an approved version change in `release-config.json`.

## Required repository setup

Configure `LIBERTIX_SIGNING_PRIVATE_KEY` in the existing main-only
`gaslux-main-publisher` environment. It must match
`Scripts/config/Libertix.CatalogPublicKey.xml`. Keep the private key out of Git,
workflow artifacts, Pages and release assets. The configured Publisher app needs its
existing repository-scoped contents write permission.

The production target-confinement ruleset gives an authorized Owner the existing
`gh-pages` write authority. The Publisher app stages the bundle for that Owner.
After verifying the successful workflow ran on the authorized `main` revision,
the Owner downloads its exact bundle and publishes from a local checkout of that
revision. Use the existing GitHub authentication for the Owner account.

```bash
gh run download "$RUN_ID" --repo LMhdez/gaslux --name "gaslux-pages-stage-$TAG" --dir "$STAGED"
gh auth setup-git --hostname github.com
bash iso-tools/publish-release-pages.sh "$CHANNEL" "$COMMIT" "$STAGED" "$PAGES_WORK" \
  https://github.com/LMhdez/gaslux.git
```

The script verifies both signatures with the embedded catalogue key, checks the
channel and source revision, and verifies all four support files. It writes the eight
files under `/<channel>/v2/`, refusing to replace a newer or unrelated release
(including the legacy channel's release on first publication). Existing
`/<channel>/` manifests, signatures and support files are untouched. Configure
GitHub Pages to deploy from the root of `gh-pages` and compare all eight served
v2 files with the staged bundle before running the protected lifecycle.

Publish and verify v2 before distributing links to the new client. Older clients
keep using the legacy signed endpoint and existing legacy release assets; do not
replace those manifests with branded filenames or delete those assets during
the transition. The new loader accepts either complete filename generation
under the same signature, hash, and release-origin rules. Only HTTP 404 on the
v2 catalogue document selects the same channel's legacy catalogue. A missing
signature, bad signature, invalid contents, hash mismatch or other fetch failure
does not trigger fallback. Relative support files are resolved from the selected
catalogue directory. Neither channel changes
its signed schema version or public key. Retiring v1 is a separate decision.
When preparing an adjacent filepool, the Install Party population tools default to
v2; use their explicit legacy option for a pre-transition client, or when its
channel's v2 catalogue is not yet published. The
compatibility page still requires the local and online signed catalogues to match
byte-for-byte, even if both catalogues' artifact names are understood.

## Runtime behavior

A stamped v2 dev executable prefers `https://lmhdez.github.io/gaslux/dev/v2/catalog.json`,
with the 404-only transition above. It verifies the selected signature and uses
the same release tag for the signed archive and both mini-ISO URLs. It does not fetch
`releases.json` and never blocks because a newer dev commit exists.
The stable version check similarly falls back only on a 404 for the v2
`releases.json` document; it verifies the signature from that same directory
and still requires the running version to match the signed version.

The public mini-ISO filenames and boot menu branding are separate from the internal
ISO9660 volume ID. Both firmware builds retain `LIBERTIXISO`, the installation
media identifier in `Scripts/config/Libertix.InstallationPolicy.json`. This is
not the Windows staging volume label; live staging discovery uses that separate label.
The mini-ISO GRUB theme displays the GASLUX title and shorter options for
800×600; kernel flags, installed-system theme and upstream attribution remain
unchanged.

Both Pages channels also contain `aria2-64.zip`, `ext4-win-driver.exe`, `grldr` and `grldr.mbr`.
GASLUX verifies each support file against the SHA-256 embedded in its versioned artifact catalogue
before using it. Support files are deliberately not attached to GitHub Releases.

A v2 stable executable first downloads and verifies `/main/v2/releases.json` and its signature. It starts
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
  --bios-iso gaslux-installer-bios.iso \
  --uefi-iso gaslux-installer-uefi.iso \
  --wpf-zip path/to/GASLUX-<version-or-sha7>-windows-x64.zip \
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
