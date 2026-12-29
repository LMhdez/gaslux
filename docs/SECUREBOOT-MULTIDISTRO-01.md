# SECUREBOOT-MULTIDISTRO-01 — distribution-specific Secure Boot contracts

Branch: `freebuff/9d131b7ae4e6b595d4ccc712`, based on `main`
`2bc7d120ea198fc735ea40e566f9120613fce37d` (2026-12-29).

Scope: distribution-specific Secure Boot mechanisms and focused firmware
validation. AGY-1 owns runtime integration, catalogue baseline compatibility
and publication; AGY-2 owns lifecycle stability and genuine Windows acceptance.
This change does not modify `main`, `gh-pages`, production releases, shared
plan validators, or catalogue metadata. Nothing here certifies production
support.

## Reused components (no second Secure Boot framework)

- `assets/live/libertix-secure-boot-chain.py` — existing PE/pkcs7/EFI db/dbx,
  SBAT and revocation verifier; unchanged and still the only chain verifier.
- `assets/live/libertix-sync-efi.sh` and the Mint/Zorin signed boot chain —
  unchanged, used as the reference mechanism for Microsoft-signed shims.
- `assets/live/gaslux_distribution_capabilities.py` — legacy capability
  metadata values (`unsupported`, `manual-enrollment`) remain accepted for
  compatibility; new mechanism strings are also accepted. Production status
  is still restricted to Mint/Zorin by existing gates.
- `assets/live/gaslux_backend_provisioning.py` — provisioning contract reused;
  legacy profile flags remain conservative and active Secure Boot requires a
  bound, measured assessment.
- Per-distro preflights/adapters: Q4OS Calamares, CachyOS Archiso/pacman,
  Bazzite bootc, Nobara Calamares, Pop!_OS distinst.
- `assets/live/gaslux_secure_boot_compat.py` — pure, read-only, fail-closed
  assessment and plan/observation contradiction checks. It never trusts
  caller-supplied `artifactsVerified`, `trustPreserved` or equivalent booleans.
- `assets/live/gaslux_secure_boot_observer.py` — real read-only evidence
  collector: reads SecureBoot/SetupMode/PK/KEK/db/dbx/MOK variables, extracts
  certificate fingerprints, runs the existing chain verifier, measures package
  versions, EFI directories, kernel signers, sbctl key custody/hooks and
  revocation state, and seals evidence bound to candidate, media, firmware
  configuration and transaction.
- `assets/live/gaslux_secure_boot_workflow.py` — operational enrollment and
  post-reboot verification with explicit user confirmation tokens. Automatic
  firmware key resets are never supported.
- Existing disposable VM/QEMU/OVMF workflows are the intended execution
  harness; `.github/workflows/gaslux-secureboot-ovmf.yml` reuses public
  `ubuntu-24.04` runners and system OVMF without new infrastructure or secrets.

## Official sources checked (2026-12-29)

| Distribution | Official references |
|---|---|
| Nobara | https://wiki.nobaraproject.org/secureboot , https://wiki.nobaraproject.org/FAQ/FAQ |
| Q4OS | https://www.q4os.org/ , https://www.q4os.org/dqa014.html , https://q4os.org/blog.html , https://q4os.org/forum/viewtopic.php?pid=35444 |
| Bazzite | https://docs.bazzite.gg/General/Installation_Guide/secure_boot/ , https://github.com/ublue-os/bazzite/blob/main/README.md |
| CachyOS | https://wiki.cachyos.org/configuration/secure_boot_setup/ , https://wiki.cachyos.org/configuration/easy_anti_cheat/ |
| Pop!_OS | https://support.system76.com/support/install-pop/ |

Verified facts pinned in code:

- Nobara: Fedora Microsoft-signed `shim-x64`; GRUB/kernel signed by Nobara.
  `nobara-eac` 1.2+ uses two CAs: Nobara EAC CA (GRUB, EAC kernel/drivers)
  and Nobara Secure Boot CA (normal kernel). Minimum packages include
  `kernel-core` 7.3.1-202.nobara / 6.18.60-200.lts.nobara, `kernel-eac-core`
  7.3.1-202.eac.nobara / 6.18.60-200.lts.eac.nobara, `grub2-efi-x64` 2.12-65,
  `nobara-eac` 1.2-1. Official CA SHA-256 fingerprints:
  EAC CA `97d9ba02b5500536058ec8f34d4b607cabaf81fd5d8f21327e35e29d15863bc2`,
  Secure Boot CA `a36d9c676fed15d645a3d2845fce8b73ab54cc2bdf33bda43705f74068416a2e`.
  Official enrollment: `sudo nobara-eac-enroll` plus manual MokManager
  confirmation; firmware must trust the Microsoft 3rd Party UEFI CA.
- Q4OS 6.11: live media ship Debian dual-signed shim/GRUB; Debian-signed kernel
  via APT. Microsoft UEFI CA 2011/2023 compatibility is checked at runtime from
  firmware db, not inferred from signed files. Calamares previously created
  `EFI/Q4OS_Andromeda` while APT updates refreshed `EFI/q4os`; the stale shim
  fails after Microsoft CA revocation. Contract enforces one `EFI/q4os`
  directory and `installEFIFallback=false`.
- Bazzite: official `secure_boot.der` from the repository, SHA-256
  `4e5c68474cb133fd8984d9599762cece9100c3e6cd8a9709aeaabd85dd9e70d1`
  (subject `O = Universal Blue, OU = kernel signing, CN = ublue kernel,
  emailAddress = security@universal-blue.org`), fetched 2026-12-29. Official
  enrollment: `ujust enroll-secure-boot-key`, password `universalblue`, then
  manual Enroll MOK. Firmware uses MOK; PK/KEK/db/dbx are not modified.
- CachyOS: official standard setup uses `sbctl`: firmware Setup Mode or manual
  key management, `sbctl create-keys`, `sbctl enroll-keys --microsoft
  --firmware-builtin` (ASUS/Gigabyte: `--microsoft` only), signing hooks and
  `sbctl sign-all`. Private keys stay local. EAC (`linux-cachyos-eac`,
  `systemd-boot-cachyos-signed`, CachyOS EAC CA) is a separate mechanism and is
  never inferred from standard Secure Boot; never sign EAC files with the
  local sbctl key.
- Pop!_OS: System76 requires Secure Boot disabled before installation. No
  upstream-supported signing mechanism was found; incompatible configurations
  are rejected before disk changes and Secure Boot is never disabled silently.

## Implemented trust mechanisms and compatibility matrix

`gaslux_secure_boot_compat.assess_secure_boot()` returns one of the six states:
`unsupported-by-firmware`, `disabled`, `enabled-trusted`,
`enrollment-required`, `incompatible-or-revoked`, `unknown`.
Every observation must contain collector-sealed evidence whose digest, measured
values, details digest, chain proof and trust-baseline comparison validate.
Changing a top-level boolean without matching measured evidence is rejected.
Every adapter calls `assert_observation_matches_plan()` before assessment, so an
active Secure Boot plan cannot use a disabled-Secure-Boot or BIOS observation,
and a disabled plan cannot use an enabled observation.
Microsoft UEFI CA trust, shim vendor trust, MOK enrollment and custom firmware
keys are separate mechanisms and are never encoded as each other. Every result
keeps `writeAuthorized=false`, `firmwareTrustModified=false`,
`automaticEnrollment=false`, `bitlockerSuspended=false`, `tpmCleared=false`.

Admission levels are separate (`secure_boot_admission()`):
`upstreamSupport`, `implementedSupport`, `laboratoryVerified`,
`productionCertified`. For Nobara/Bazzite/CachyOS/Pop!_OS, implementation
exists and upstream support is documented, but laboratory verification and
production certification stay false. Q4OS has laboratory verification of the
real Debian-signed shim/GRUB/kernel chain under OVMF Secure Boot (run
`52551526994`), but production certification and production eligibility stay
false. Mint/Zorin retain existing production behavior.

| Distribution | Mechanism | BIOS/MBR | UEFI/GPT with Secure Boot ON | Required user interaction |
|---|---|---|---|---|
| Nobara | Microsoft-signed shim + Nobara MOK CAs | Not applicable (SB off) | Allowed only after both Nobara CAs in MOK, minimum signed packages, shim boot entry, and Microsoft CA trust in db | Run `sudo nobara-eac-enroll`; confirm both CAs in MokManager; preserve existing trust and enable Microsoft 3rd Party UEFI CA/Secure Boot only if missing |
| Q4OS | Debian Microsoft-signed shim/GRUB/kernel | Not applicable (SB off) | Allowed only with Debian-signed artifacts, one `EFI/q4os` directory, `installEFIFallback=false`, Microsoft CA 2011/2023 in db | Manual firmware change only after verifying existing trust, backup and recovery if Microsoft 3rd Party UEFI CA is absent |
| Bazzite | Microsoft-signed shim + Universal Blue MOK | Rejected (UEFI/GPT only) | Allowed only with UBlue key in MOK, Microsoft CA in db, verified Bazzite bootc/OSTree deployment on Btrfs, unchanged fallback entry | `ujust enroll-secure-boot-key` with explicit confirmation, password `universalblue`, manual Enroll MOK |
| CachyOS | Local `sbctl` custom firmware keys | Not applicable (SB off) | Allowed only with local custom db key, Setup Mode disabled, Microsoft/OEM keys preserved, signed GRUB/kernel, pacman hook verified | Explicit authorization; guided firmware Setup Mode/Custom mode; `sbctl create-keys`, `sbctl enroll-keys --microsoft --firmware-builtin`, signing hooks; never automatic/reset |
| Pop!_OS | Disabled-required | SB off | Rejected (`POPOS_REQUIRES_SECURE_BOOT_DISABLED`) before disk changes | Disable Secure Boot manually in firmware |
| Mint / Zorin (regression reference) | Microsoft-signed shim chain | Existing path | Existing verified Microsoft authority check | Existing flow unchanged |

## Firmware trust preservation and operational integration

- Generic "restore factory keys" recommendations were removed. Every procedure
  first asks to capture and verify the existing trust configuration, backup and
  recovery requirements, then preserve Microsoft, OEM and custom keys. No
  procedure resets all keys automatically.
- `capture-baseline` records PK/KEK/db/dbx/MOK fingerprints and fallback
  `BOOTX64.EFI` hash. `trustPreserved` compares post-transaction state against
  that baseline and rejects missing baseline anchors or changed fallback.
- `plan_enrollment_workflow()` returns the official guided steps and a
  transaction-bound confirmation token. `run_confirmed_enrollment()` executes
  only explicit interactive MOK enrollment for Nobara/Bazzite after all
  confirmation fields pass. CachyOS firmware-key enrollment stays manual/guided;
  automatic key reset is refused.
- `verify_after_reboot()` re-observes real firmware/artifact state and assesses
  it against the same binding and baseline.
- Windows UI and shared validators remain owned by AGY-1. The pending complete
  empty-authority correction in PR #757 is recorded as `ac04Satisfied=false`
  and `ac05Satisfied=false`; AC04/AC05 are not claimed satisfied here.

## Local checks executed

Environment: Ubuntu 24.04 container, Python 3.12.3, pytest 9.2.0, ruff 0.17.8;
no KVM/QEMU/OVMF or `sbverify`/`mokutil`/`sbctl` installed.

1. `ruff check --select E9,F63,F7,F82` on all changed Python files: **PASS**.
2. `pytest -q auto_tests/tests/test_secure_boot_distributions.py`: **48
   passed** (includes a synthetic-efivar, real-`libertix-secure-boot-chain.py`,
   real-OpenSSL + mocked-`sbverify` collector end-to-end test, forged-boolean
   rejection, every-adapter contradiction tests, admission, legacy metadata,
   and workflow confirmation tests).
3. `pytest -q auto_tests/tests/test_secure_boot_chain.py`: **PASS** (existing
   chain verifier regressions).
4. `test_nobara_calamares_adapter.py`: only two pre-existing baseline failures
   unrelated to this change (`cleanup-bcd-main.py` missing at expected
   `/usr/local/lib/libertix`, and missing `assert_nobara_early_write_admission_or_exit`
   symbol); all other tests pass.
5. YAML parse and `bash -n` on every workflow run block: **PASS**.
6. Official Debian trixie package index resolution checked locally for
   `shim-signed`, `grub-efi-amd64-signed`, `grub-efi-amd64-bin`,
   `linux-image-amd64` and its signed kernel package.

## Focused firmware validation and evidence matrix

| AC | Status | Evidence and gaps |
|---|---|---|
| AC01 | Verified in docs | Official URLs and versions above checked 2026-12-29. |
| AC02 | Reused | Existing chain verifier, Mint/Zorin chain, #601/#644 Nobara EFI/backend, Q4OS Calamares adapter, Bazzite bootc, CachyOS pacman, Pop distinst contracts remain in place. |
| AC03 | PASS | Capability admission levels separate upstream/implemented/lab/production; legacy capability metadata preserved; Mint/Zorin unchanged. |
| AC04 | Partial | Shared plan/catalogue validators were not edited. AGY-1's complete empty-authority correction still pending in PR #757; `ac04Satisfied=false`. |
| AC05 | Partial | Same AGY-1 dependency; `ac05Satisfied=false`. |
| AC06 | PASS (unit), OVMF job prepared | Collector measures real efivars/chain proof and rejects forged booleans; OVMF workflow runs on public runners. |
| AC07 | PASS (contract), real chain pending job result | Nobara shim/MOK/EAC rules, pinned CA fingerprints, package minima and procedure tested. Real signed ISO/MOK firmware run not yet completed. |
| AC08 | PASS (contract + real OVMF chain) | Q4OS Debian shim/kernel, Microsoft 2011/2023 runtime observation, EFI directory identity and fallback refusal tested; OVMF runs `52551526994` and `52552780324` booted real Debian trixie signed shim/GRUB/kernel under OVMF Secure Boot and rejected a tampered GRUB. Full Q4OS live/installed update+reboot not run. |
| AC09 | PASS (contract), real chain pending | Bazzite UBlue key pin, official key download check, enrollment procedure, atomic deployment/Btrfs/fallback checks and update persistence semantics tested. Real bootc update/rollback not executed. |
| AC10 | PASS (contract), real chain pending | CachyOS sbctl custom key preservation, local key custody, signing/hook persistence, Setup Mode authorization and EAC separation tested. Real pacman update/reboot not executed. |
| AC11 | PASS (contract + unit) | Pop!_OS rejects active Secure Boot before provisioning; never auto-disables; contradictory observation tests cover adapters. |
| AC12 | PASS (unit) | dbx/revoked/unsigned/tampered/lost-trust cases rejected; chain verifier tests also pass. |
| AC13 | PASS (contract) | Result contract preserves PK/KEK/db/dbx, unrelated MOK, Windows Boot Manager, BCD, WinRE and BitLocker/TPM boundaries; no real Windows boot in this focused pass. |
| AC14 | PASS (existing tests) | `test_secure_boot_chain.py` and legacy capability compatibility pass; Mint/Zorin path unchanged. |
| AC15 | PARTIAL REAL RUN | Public GitHub Actions OVMF runs passed for Q4OS/Debian signed chain positive boot, tampered-GRUB rejection and Secure Boot disabled comparison. Nobara/Bazzite/CachyOS full install/enrollment/update jobs still pending. |
| AC16 | PENDING REAL RUN | Update persistence encoded in contracts/tests; real update + reboot with enforcement requires AGY-2 VM execution. |
| AC17 | PASS | Capability admission and preflight/provisioning gates reflect actual prerequisites without relaxing production eligibility. |
| AC18 | Prepared | Bound observations, negative fixtures and policy matrix ready for AGY-2 genuine Windows acceptance; not claimed as passed. |

## Real OVMF execution evidence

Workflow: `.github/workflows/gaslux-secureboot-ovmf.yml` (public
`ubuntu-24.04`, no secrets, no Windows credentials). Jobs:

- `contracts`: runs the full new Secure Boot distribution suite and existing
  chain verifier suite; downloads official Bazzite `secure_boot.der` and checks
  pinned SHA-256.
- `ovmf_q4os_debian_chain`: downloads real Debian trixie signed
  `shim-signed`, `grub-efi-amd64-signed` and signed `linux-image-amd64`
  packages, builds a disposable UEFI ISO, boots it under OVMF Secure Boot with
  `OVMF_CODE_4M.secboot.fd` + `OVMF_VARS_4M.ms.fd`, proves the signed
  shim/GRUB/kernel chain reaches the guest, then proves a tampered GRUB is
  rejected, then boots with Secure Boot disabled for firmware-state comparison.
  Serial logs, `sbverify --list` outputs and artifact hashes are uploaded as
  artifacts.

Real run IDs and artifact digests:

- Evidence run `52551526994` on commit
  `c12d0136b21e6f70fbfb9853af3b41580b3bb365`: both jobs passed; artifact
  `ovmf-secureboot-q4os-evidence` id `18157547721`, size `1128633` bytes,
  digest `sha256:8555cbd285cb468cada4ddc2806c510b48ee64e16ece13e485228aaac0237fd9`.
- Head verification run `52552780324` on commit
  `3e868a30` (adds admission evidence metadata): both jobs passed; artifact
  `ovmf-secureboot-q4os-evidence` id `18158601408`, size `1128391` bytes,
  digest `sha256:b5f1c07818089c67599a52f6111fcbf837cae1242e5fc0213bfad3a8eaa6d061`.
- Both runs prove: real Debian trixie `shim-signed` + `grub-efi-amd64-signed`
  + signed `linux-image-amd64` booted through OVMF Secure Boot to the guest
  marker; the tampered GRUB image did not reach the marker; the same image
  booted with Secure Boot disabled for firmware-state comparison. The
  contracts job also ran all 48 distribution tests, existing chain tests, and
  verified the official Bazzite `secure_boot.der` SHA-256.

Not yet executed by these runs: full Q4OS guest installation/update/reboot,
Nobara signed chain plus MOK enrollment in OVMF, Bazzite Universal Blue MOK
enrollment, CachyOS sbctl signing/update persistence, and Pop!_OS guest
rejection run. Those remain open under AGY-2 coordination. No production
certification or physical-hardware authorization is claimed.

## PR state

The repository ruleset `gaslux-production-target-confinement` blocks updates
to `freebuff/9d131b7ae4e6b595d4ccc712` (the PR #759 head). The allowed `fix/**`
branch `fix/secureboot-multidistro-01` carries these commits and is open as
draft PR #763, referencing and keeping #759 draft. AGY-1 coordination for
Windows UI/shared validators and the complete empty-authority correction in
PR #757 remains pending; AC04/AC05 are not claimed satisfied.
