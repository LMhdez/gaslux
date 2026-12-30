# PR #779 candidate acceptance matrix

Candidate code HEAD: `6292bef8e8884607d60cc7ee40c763427868df3e`.
This matrix records evidence for the GASLUX branding successor to PR #770.
Documentation-only commits after the candidate code HEAD do not change the
packaged code or its artifacts.

## Evidence base

- Exact-candidate packaging run [`52848681493`](https://github.com/LMhdez/gaslux/actions/runs/52848681493):
  all 11 active PR-mode jobs passed.
- Windows artifact `gaslux-wpf-6292bef` (id `18279884670`):
  `GASLUX-6292bef-windows-x64.zip`, 4,155,351 bytes, SHA-256
  `c4e7c74c01700331ab775a80f85ecfede8486eae768b5f5f3b76286c35663fed`.
  It contains exactly one file, `GASLUX.exe`, 4,413,952 bytes, SHA-256
  `fa12d20845c4513405685d75a83ba12faf36d0dc24be1b6d36a50f8dbf50ab1a`,
  with embedded revision `dev_6292bef`.
- Mini-ISO artifact `gaslux-mini-isos-6292bef` (id `18280963354`): built and
  boot-tested in BIOS, UEFI, UEFI-disabled and Secure Boot modes.
- Isolated metadata artifact `gaslux-isolated-metadata-6292bef` (id
  `18281692648`): `releases.json` binds the inspected WPF ZIP SHA-256 and ISO
  SHA-256s `b971bb98...` (BIOS) and `ba8a6b9d...` (UEFI); `catalog.json` has
  five distributions; both detached signatures are present.
- Local focused tests passed for the publisher migration regression, release
  metadata, GASLUX branding, file-pool checksums, published release handling,
  installation guards and the corrected Secure Boot refusal assertion.

## AC01-AC15

| AC | Requirement | Status | Evidence and remaining limits |
| --- | --- | --- | --- |
| AC01 | Public GASLUX artifacts | Pending publication | Exact candidate artifacts exist and passed PR-mode packaging. Public downloads remain the `d6bc1a8` Libertix-named prerelease until authorized integration and protected publication run. |
| AC02 | Actual `GASLUX.exe` | Pass (candidate artifact) | Inspected ZIP contains the single real `GASLUX.exe` with matching hash and embedded revision. Windows build, VSTest and Pester ran on `windows-2022`; no interactive desktop launch was performed in this Linux runner. |
| AC03 | ZIP/ISO names | Pass (candidate artifact) | Candidate names are `GASLUX-6292bef-windows-x64.zip`, `gaslux-installer-bios.iso` and `gaslux-installer-uefi.iso`; public release still uses historical Libertix names. |
| AC04 | Manifests, signatures and consumers | Pass (isolated candidate) | Isolated signing/publication/recovery and packaged-application catalogue verification jobs passed; legacy and v2 manifests are signed. Published GitHub Releases consumer verification waits for protected publication. |
| AC05 | Branding in UI and recovery | Pass (automated evidence) | GASLUX public branding tests and Windows Pester/VSTest safety suites passed. Recovery/protocol compatibility identifiers intentionally keep inherited Libertix names. No visual UI screenshot review was done here. |
| AC06 | Compatibility demonstrated | Pass (candidate) | Netstandard2.0 probes passed on Ubuntu and Windows; publisher regression proves `/v2/` publication preserves legacy signed files; fallback happens only on v2 document 404. Public `/v2/` does not exist until publication. |
| AC07 | Regression tests | Pass | Exact-candidate run passed installation/provenance/release contracts, Windows VSTest/Pester/collector tests, ISO builds and four firmware boots. The earlier `test_boot_maintenance.py` failure was a baseline mismatch reproduced on main and corrected. |
| AC08 | Branding regressions | Pass | GASLUX branding tests and required Windows Pester suite passed on the exact code HEAD. |
| AC09 | Branding versus exceptions | Pass | Public names are GASLUX; inherited recovery, protocol, diagnostic and compatibility identifiers are retained where changing them could break existing recovery data. |
| AC10 | Inspect artifacts | Pass | Final Windows ZIP/EXE and isolated metadata were downloaded and inspected; metadata WPF hash matches the inspected ZIP. ISO boot jobs passed on the final run. |
| AC11 | Security and signing preserved | Pass | No historical release asset or signature was changed; production signing/publishing jobs stayed skipped and restricted to main `workflow_dispatch`; no ruleset bypass was used. |
| AC12 | No unrelated or duplicate work | Pass | PR #779 is the single active successor; #770 is marked superseded with history preserved. Documentation corrections are separate from code. |
| AC13 | GPL and attribution | Pass | GPL-3.0 license, third-party notices, Libertix origin and contributor credits are retained. |
| AC14 | Classify Libertix references | Pass | README and public-status documentation distinguish public GASLUX names from inherited internal/compatibility Libertix identifiers. |
| AC15 | Final HEAD checks pass | Pass for code HEAD; docs addendum pending its own checks | `6292bef8` passed all 11 active packaging jobs and PR checks. A documentation-only commit follows; packaging is not repeated for it. |

## Publication gate

Protected release publication remains gated by authorized integration on
`main`. After that integration, the existing release workflow must be run from
`main` and its real public downloads, production signatures, `/v2/` catalogue
and legacy catalogue compatibility must be verified.
