# GASLUX-Q4OS — ISO signed provenance (Q4OS-ISO-SIGNED-PROVENANCE-01)

> **Atualização de evidência, 24-12-2026 UTC:** as referências abaixo a um
> candidato não submetido e a testes Linux pendentes são instantâneos
> históricos. Na [PR #628](https://github.com/LMhdez/gaslux/pull/628),
> HEAD `9f74dc28417dca4a1128cab9bb0abfd30a12f28a`, o
> [job Linux](https://github.com/LMhdez/gaslux/actions/runs/51598151559/job/159479952927)
> passou 67 testes sintéticos no merge de PR
> `a713809e2b4c443d975c59ea5aa1b2e70c10a0df`, com base
> `40436377e11b5f5f6cc436e774319204e26bf88f`. Não prova testes numa
> composição posterior nem montagem real, boot ou instalação.

**22 November 2026 — UNSIGNED / EXPERIMENTAL / DENY-ONLY.**
Stacked parent: [PR #345](https://github.com/LMhdez/gaslux/pull/345).
Neither independent Safety review on #338 nor a signed ISO provenance
chain has been verified. The previous #318 `CHANGES_REQUIRED` does not
become approval merely because the latest offline CI passes.

## Official source and cryptographic trust

- The [Q4OS downloads page](https://q4os.org/downloads1.html) lists
  Plasma native Live media separately from WinSetup.exe; the latter
  is not a native dual-boot installation backend.
- The [official SourceForge stable folder](https://sourceforge.net/projects/q4os/files/stable/)
  lists ISO files and `md5sum.txt`. The [exact release page](https://sourceforge.net/projects/q4os/files/stable/q4os-6.10-x64.r2.iso/download)
  publishes SHA-256
  `1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d`.
- **No ISO-specific detached signature, trustworthy signing-key
  fingerprint, or independent publisher signing chain was located**
  in the checked official listings. This is **NOT_VERIFIED**, not
  a proof that none could exist elsewhere. Signing keys for the
  Q4OS APT repository do **not** validate native ISO releases.
- The historical Gaslux signed catalogue signs other artifacts,
  not this Q4OS 6.10 r2 ISO. Never generate a fake release key or
  sign the proposed experimental candidate with an unauthorized key.

## Historical full-byte inspection, 22 November 2026

[Action #45036542249](https://github.com/LMhdez/gaslux/actions/runs/45036542249)
completed **SUCCESS** at SHA
`fee6674f504cc7e994161be52f940b36d9566d28`. On a disposable
runner, the workflow downloaded the Q4OS 6.10 r2 x86_64 native ISO
into a private mode-0700 folder, mode-0600 file; it checked the full
SHA-256 and inspected a mounted filesystem without executing code
from the ISO. This historical result depends on the private-runner
assumption; it did not independently bind the mount to the hashed inode.

| Actual observation | Result |
| --- | --- |
| ISO | `q4os-6.10-x64.r2.iso` |
| **Measured exact size** | **1 851 392 000 bytes** |
| Measured complete SHA-256 | `1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d` |
| SourceForge public checksum | MATCH |
| ISO9660 / El Torito | PASS |
| Live SquashFS | PASS |
| Debian OS identity | `ID=debian`, `VERSION_ID=13` |
| Native Q4OS release marker | `6.10-deb13uN` pattern verified |
| Kernel and initramfs | Present under `/live`, names stored in evidence |
| Calamares configuration | Settings `sequence` is a list; content not verified |
| Calamares `installEFIFallback` | **true** (potential Windows ESP hazard) |
| Independent publisher signing key and signature | **NOT VERIFIED** |
| Signed Gaslux ISO catalogue entry | **NOT AVAILABLE** |
| QEMU boot / Guest / installation | **NOT EXECUTED** |

The actual measurement differs from historical evidence:
[ISO bytes #43936058057](https://github.com/LMhdez/gaslux/actions/runs/43936058057)
and [Calamares config #43964771409](https://github.com/LMhdez/gaslux/actions/runs/43964771409)
both dated 16 Nov 2026. They are useful comparison, not a substitute
for fresh byte measurements or a publisher signature.

## Candidate code and historical readback

[`auto_tests/tools/q4os_official_iso_provenance.py`](../auto_tests/tools/q4os_official_iso_provenance.py)
uses the existing pinned read-only descriptor SHA-256 contract:
`O_NOFOLLOW`, directory FD, private ownership, regular file with
one link, stable `fstat` identity, byte hashing with `pread`.
`fdAccessModeReadOnly` describes the measured descriptor's access mode;
it does not prevent same-UID mutation through another descriptor or prove
the file immutable.
It checks the same public hash before and after mounted ISO inspection.
The historical workflow used `xorriso` for ISO9660/El Torito;
the candidate uses `unsquashfs -cat` to read literal fields from
the mounted filesystem, with a duplicate-key rejecting SafeLoader.
The reader limits captured `unsquashfs` stdout to 65,537 bytes (one byte
beyond the 65,536-byte acceptance limit), kills and reaps the process on
oversize output or timeout, and discards stderr. This bounds captured output;
it does not authenticate mounted content or eliminate the races below.

The diagnostic requires a trusted, isolated private runner: no other
process may change its ISO path, directory, loop device, mount, or mounted
files while inspection runs. It checks read-only mount options and a
loop backing **pathname**, not the loop's retained backing inode. That
pathname can be replaced; matching before/after hashes do not bind the
mounted filesystem to the measured file. Directory identity checks detect
some replacements at their checkpoints, not transient swaps or hostile
ancestor changes. Neither an FD-bound mount nor QEMU binding is proven.

Negative tests import the actual Python module. They reject
wrong release/OS identity, missing kernel/initramfs or a non-list sequence,
invalid and duplicate YAML, unauthorized SquashFS member paths,
false signing signals and altered media. Existing readiness tests
also cover hash/size mismatch, symbolic/hard links, replaced path,
in-place mutation, invalid and writable file descriptors.
`calamaresSettingsSequenceIsList` checks list shape only, including an
empty list; it does not verify sequence contents, an installer executable
or an executable installation graph. `configurationFamily` identifies
the inspected configuration paths, not an installed or runnable program.

## Experimental catalogue-compatible candidate

[`auto_tests/fixtures/q4os_6_10_r2_unsigned_catalog_candidate.json`](../auto_tests/fixtures/q4os_6_10_r2_unsigned_catalog_candidate.json)
pins `isoInstallerSizeBytes=1851392000` and the exact public SHA-256
with the same media field names as Gaslux `release-config.json`.
It is deliberately marked `UNSIGNED_EXPERIMENTAL_CATALOG_CANDIDATE`,
`candidateOnly=true`, `signed=false`, `stable=false` and
`productionEligible=false`. Unknown publisher key, signing chain,
signature and still-unverified boot/firmware combinations are
explicitly absent or denied. No stable-catalog change was made.
The fixture's `historicalEvidence` readback booleans and Action-head SHA
are claims attributed to the cited historical run, not observations
rechecked by this candidate.

The historical CI readback emitted
`candidateCatalogFieldsUnsigned` under the historical version 1 schema.
A schema is **not** an authenticating signature, and matching hashes
are **not** publisher signing proof. The candidate uses schema version 2
for the narrowed evidence fields; historical version 1 reports are not
validated by the version 2 schemas. The version 1 schemas are available at
the verified #351 head `be3bda9eda2598cff8943af48580112e5922cd7e`:

- [Native live readiness schema v1](https://github.com/LMhdez/gaslux/blob/be3bda9eda2598cff8943af48580112e5922cd7e/schemas/gaslux-q4os-native-live-readiness.schema.json)
- [ISO provenance evidence schema v1](https://github.com/LMhdez/gaslux/blob/be3bda9eda2598cff8943af48580112e5922cd7e/schemas/gaslux-q4os-iso-provenance-evidence.schema.json)

## Blockers to live boot and release

1. Independently trusted publisher release signature/key, or a
   maintainer-approved and audited alternative origin policy.
2. Independently verified Safety reviews for #318, #338, #345
   and the exact differential of this task.
3. Authenticated same-VM bind of ISO → inherited QEMU FD → owned
   QCOW2 and firmware → kernel/userspace → Guest-origin witness.
   Reuse HOST/FD and Guest Peer from `dev`; never clone or bypass.
4. Before **any** installer action, review Calamares
   `installEFIFallback: true` and Windows ESP ownership.
5. Windows dual-boot, kernel/bootloader update and rollback remain
   entirely unverified.

**Gates unchanged:** `QEMU_FD_BACKING_VERIFIED=false`,
`productionStorageWritesAuthorized=false`,
`q4osNativeInstallationVerified=false`,
`sameDiskDualBootVerified=false`,
`windowsInPlaceRollbackProven=false`,
`releaseEligible=false`, `stable=false`.

**No merge or installation authorization.**
Generated-by: GPT-6; GPL-3.0; independent Safety review required.

## 24 December 2026 — isolated candidate

The candidate based on dev `40436377e11b5f5f6cc436e774319204e26bf88f`
includes the preserved mount-check patch. It compares exact mount option
tokens and loop backing and ISO **pathnames**; this is not independent
mount identity proof. Both historical workflows and the QEMU stack are
excluded. The new
[`q4os-provenance-contracts.yml`](../.github/workflows/q4os-provenance-contracts.yml)
defines unprivileged Linux checks for both complete synthetic suites on
relevant PRs to `dev` and `dev` pushes. Its tests use synthetic files and
mock mount probes: no ISO download, real mount, block device or QEMU.
Actions and Python dependency installation require network access. The
workflow had not run on that local candidate at the time. It later passed
on the #628 PR merge described in the evidence update above, but that result
does not validate the new combined candidate.

The diagnostic requires Linux, Python 3.11+, `fcntl`, `os.pread`,
`O_NOFOLLOW`/directory-FD support and PyYAML, plus `findmnt`, `losetup`
and `unsquashfs` for mounted inspection. The tests additionally require
pytest and jsonschema; Ruff is needed for lint. PyYAML is not declared
in the existing `auto_tests` dependency manifest. The historical workflow
also used `xorriso`; it is not included in this candidate.

For a prepared Linux test environment, install the missing Python
dependencies explicitly, for example
`python -m pip install 'PyYAML>=6,<7' 'pytest>=9,<10' 'jsonschema>=4,<5' 'ruff>=0.8,<1'`.
No installation is performed by the candidate. Missing PyYAML produces
`MEDIA_INSPECT_EXTERNAL_FAILURE`, not a malformed-media finding;
YAML-dependent tests fail explicitly when it is unavailable.

A broader Windows/Python 3.15 test run with
an `fcntl` stub failed due to missing POSIX APIs (including `O_NOFOLLOW`)
and symlink privileges. The selected
Windows mock-only tests do not validate Linux FDs, permissions, path
replacement or real loop/mount behavior. A Linux offline run of both
`auto_tests/tests/test_q4os_native_live_boot_readiness.py` and
`auto_tests/tests/test_q4os_official_iso_provenance.py`, plus independent
Safety review, remains required. No real mount, ISO download, QEMU or
installer is authorized by this candidate.

At 24 December 2026, approximately 13:36 UTC, #351 remained at
`be3bda9eda2598cff8943af48580112e5922cd7e`, based on #345 at
`ad1e3fee3b7b20b765daa89b525fff806e5b5a08`. This candidate includes the
readiness module and schemas needed by the extracted provenance tests, plus
the unsigned fixture and existing `dev` test configuration and release
catalog. It does **not** incorporate the unique QMP/FD and QEMU work from
#299, #318 or #338, nor the older Windows boundary from #266 and evidence
directory work from closed #256. Those layers are not proven redundant or
reviewed by this extraction, and would require separate reconciliation
and Safety review before any use.

## 25 December 2026 — upstream check and #558 provenance classifier

Live read-only checks against `q4os.org/downloads1.html`, SourceForge
`/projects/q4os/files/stable/`, `mirror.velden.media/isos/q4os/stable/`,
and the Q4OS forum (`viewtopic.php?id=6390`, 2026-12-04) confirmed:

- **No detached GPG signature exists** for Q4OS native ISOs yet; upstream
  states image signing is *"a task in progress"*. Only `md5sum.txt` and
  SourceForge HTTPS SHA-256 metadata are published.
- **6.10 r2 removed from `/stable/`**: `downloads.sourceforge.net/project/q4os/stable/q4os-6.10-x64.r2.iso`
  returns HTTP **404** (its MD5 remains listed in `md5sum.txt`).
- **6.11 r1** remains HTTP 200 (`Content-Length: 1855488000`, SourceForge SHA-256
  `e29032193ac73f97184e520935ce6af24dbb2cd3bbf813fe25d4c33b89775463`).
- **6.11 r2** (released 24 December 2026) is HTTP 200 (`Content-Length: 1847296000`,
  SourceForge SHA-256 `b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0`).
- `q4os-winsetup-6.11-r2.zip` is Windows filesystem-contained setup media and
  remains **strictly rejected** under `AGENTS.md`.
- No ISO bytes were downloaded or locally hashed in this check; `schemaVersion: 2`
  reports and existing `q4os_6_10_r2_unsigned_catalog_candidate.json` invariants
  remain intact.
- `classify_provenance_for_report()` in `q4os_official_iso_provenance.py`
  delegates to `assets/live/gaslux_q4os_preflight.py:classify_q4os_source_provenance()`
  so HTTPS-only SHA-256 matches are never upgraded to cryptographically signed
  status and never authorize installation or release.
