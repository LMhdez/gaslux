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
- `assets/live/gaslux_distribution_capabilities.py` — capability model reused;
  only the `secureBoot` mechanism values for the five owned backends changed.
- `assets/live/gaslux_backend_provisioning.py` — provisioning contract reused;
  active Secure Boot now requires an assessment from the new module.
- Per-distro preflights/adapters: Q4OS Calamares, CachyOS Archiso/pacman,
  Bazzite bootc, Nobara Calamares, Pop!_OS distinst.
- New single module: `assets/live/gaslux_secure_boot_compat.py`
  (pure, read-only, fail-closed assessment; never signs or enrolls keys).
- Existing disposable VM/QEMU/OVMF workflows are the intended execution
  harness; no parallel harness was added.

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
Microsoft UEFI CA trust, shim vendor trust, MOK enrollment and custom firmware
keys are separate mechanisms and are never encoded as each other. Every result
keeps `writeAuthorized=false`, `firmwareTrustModified=false`,
`automaticEnrollment=false`, `bitlockerSuspended=false`, `tpmCleared=false`.

| Distribution | Mechanism | BIOS/MBR | UEFI/GPT with Secure Boot ON | Required user interaction |
|---|---|---|---|---|
| Nobara | Microsoft-signed shim + Nobara MOK CAs | Not applicable (SB off) | Allowed only after both Nobara CAs in MOK, minimum signed packages, shim boot entry, and Microsoft CA trust in db | Run `sudo nobara-eac-enroll`; confirm both CAs in MokManager; enable Microsoft 3rd Party UEFI CA and Secure Boot in firmware |
| Q4OS | Debian Microsoft-signed shim/GRUB/kernel | Not applicable (SB off) | Allowed only with Debian-signed artifacts, one `EFI/q4os` directory, `installEFIFallback=false`, Microsoft CA 2011/2023 in db | Manual firmware change only if Microsoft 3rd Party UEFI CA is absent |
| Bazzite | Microsoft-signed shim + Universal Blue MOK | Rejected (UEFI/GPT only) | Allowed only with UBlue key in MOK, Microsoft CA in db, verified Bazzite bootc/OSTree deployment on Btrfs, unchanged fallback entry | `ujust enroll-secure-boot-key` with explicit confirmation, password `universalblue`, manual Enroll MOK |
| CachyOS | Local `sbctl` custom firmware keys | Not applicable (SB off) | Allowed only with local custom db key, Setup Mode disabled, Microsoft/OEM keys preserved, signed GRUB/kernel, pacman hook verified | Explicit authorization; guided firmware Setup Mode/Custom mode; `sbctl create-keys`, `sbctl enroll-keys --microsoft --firmware-builtin`, signing hooks; never automatic |
| Pop!_OS | Disabled-required | SB off | Rejected (`POPOS_REQUIRES_SECURE_BOOT_DISABLED`) before disk changes | Disable Secure Boot manually in firmware |
| Mint / Zorin (regression reference) | Microsoft-signed shim chain | Existing path | Existing verified Microsoft authority check | Existing flow unchanged |

## User experience and Windows protection

- Preflights accept active Secure Boot only with a verified observation from
  `assess_secure_boot()`; missing/unknown/contradictory states fail closed.
- Enrollment-required results expose the exact official command, manual steps
  and warnings. No unattended MOK import, no automatic firmware trust reset.
- Pop!_OS rejects before destructive operations and tells the user to disable
  Secure Boot manually.
- Every result preserves Microsoft/OEM PK, KEK, db, dbx, unrelated MOK entries,
  Windows Boot Manager, BCD, WinRE, Windows data, BitLocker recovery readiness
  and transaction-owned EFI resources. TPM is never cleared.

## Negative and regression tests executed locally

Environment: Ubuntu 24.04 container, Python 3.12.3, pytest 9.2.0, ruff 0.17.8;
no KVM/QEMU/OVMF or `sbverify`/`mokutil`/`sbctl` installed.

Commands and results:

1. `ruff check` on all 11 changed Python files: **PASS**.
2. `pytest -q auto_tests/tests/test_secure_boot_distributions.py auto_tests/tests/test_secure_boot_chain.py auto_tests/tests/test_localization.py`:
   **109 passed** (new suite plus existing chain verifier and localization).
3. `pytest -q auto_tests/tests/test_gaslux_functional_contracts.py`:
   **3 passed, 1 skipped** (the pinned dev-checkout test is skipped without
   `GASLUX_FUNCTIONAL_TEST_SOURCE`; local exit is 1 only because the repo's
   pytest config forbids skipped outcomes). All provisioning profiles retain
   `writeAuthorized=false`.
4. Focused review of existing suites: baseline failures unrelated to this
   change were observed on `main` (missing `cleanup-bcd-main.py` at expected
   `/usr/local/lib/libertix`, missing lab shell scripts, missing
   `assert_nobara_early_write_admission_or_exit` symbol, and shell plan loader
   output). They are recorded as pre-existing environment/baseline failures,
   not masked or caused by this change.

Covered negative cases: unknown firmware/Secure Boot state; malformed
observation; missing Microsoft CA trust; missing Nobara CA/MOK; EAC kernel
installed without enrollment; missing signed Nobara minimum packages; direct
GRUB entry instead of shim; Q4OS EFI directory mismatch, fallback replacement
and non-Debian kernel signer; Bazzite missing UBlue key, non-Btrfs root,
unverified atomic deployment, changed fallback; CachyOS Setup Mode with Secure
Boot enabled, missing custom keys, non-local private key, missing signing/hook,
EAC not inferred from standard Secure Boot; Pop!_OS enabled rejection;
revoked db/dbx hash/certificate, unsigned/tampered artifact and lost
pre-existing trust; no firmware/write/BitLocker/TPM mutation in any result.

## Focused firmware validation and evidence matrix

| AC | Status | Evidence and gaps |
|---|---|---|
| AC01 | Verified in docs | Official URLs and versions above checked 2026-12-29. |
| AC02 | Reused | Existing chain verifier, Mint/Zorin chain, #601/#644 Nobara EFI/backend, Q4OS Calamares adapter, Bazzite bootc, CachyOS pacman, Pop distinst contracts remain in place. |
| AC03 | PASS | Capability and provisioning models reused. |
| AC04 | Partial | Shared plan/catalogue validators were not edited. AGY-1's P0 empty-authority handling is already in main `2bc7d120`. No live AGY-1 coordination channel was available; this PR stays outside shared validators and catalogue publication. |
| AC05 | PASS (inherited) | Empty authority list remains valid in schemas, `DistributionCatalogLoader` and `InstallationPlanValidator` from `2bc7d120`; not duplicated here. |
| AC06 | PASS (unit) | Six-state fail-closed assessment tests pass; real firmware probing not executed. |
| AC07 | PASS (contract), real chain not executed | Nobara shim/MOK/EAC rules, pinned CA fingerprints, package minima and procedure tested. Real signed ISO boot under OVMF not executed. |
| AC08 | PASS (contract), real chain not executed | Q4OS Debian shim/kernel, Microsoft 2011/2023 runtime observation, EFI directory identity and fallback refusal tested. |
| AC09 | PASS (contract), real chain not executed | Bazzite UBlue key pin, enrollment procedure, atomic deployment/Btrfs/fallback checks and update persistence semantics tested. Real bootc update/rollback not executed. |
| AC10 | PASS (contract), real chain not executed | CachyOS sbctl custom key preservation, local key custody, signing/hook persistence, Setup Mode authorization and EAC separation tested. Real pacman update/reboot not executed. |
| AC11 | PASS | Pop!_OS rejects active Secure Boot before provisioning; never auto-disables. |
| AC12 | PASS (unit) | dbx/revoked/unsigned/tampered/lost-trust cases rejected; existing chain verifier tests also pass. |
| AC13 | PASS (contract) | Result contract preserves PK/KEK/db/dbx, unrelated MOK, Windows Boot Manager, BCD, WinRE and BitLocker/TPM boundaries; no real Windows boot in this focused pass. |
| AC14 | PASS (existing tests) | `test_secure_boot_chain.py` and localization pass; Mint/Zorin path unchanged. |
| AC15 | NOT EXECUTED | No QEMU/OVMF/KVM available locally and no root to install them. Must be run by the AGY-1/AGY-2 disposable VM harness with real ISOs. |
| AC16 | NOT EXECUTED (real boot) | Update persistence is encoded in contracts/tests only; real update + reboot with enforcement requires VM execution. |
| AC17 | PASS | Capability strings, preflight/provisioning gates and per-distro manual procedures/warnings reflect actual prerequisites. |
| AC18 | Prepared | Verified-configuration observations, negative fixtures and policy matrix are ready for AGY-2 genuine Windows FULL acceptance; not claimed as passed. |

## Local artifact digests

```text
SHA-256 of changed files after formatting:
gaslux_secure_boot_compat.py    ee60c970f3ab4b12210f6e1582f02b2aac3552e807887f10b4de1ddd4daae34f
gaslux_backend_provisioning.py  b18bf4e302ac289eba11e91639b391f304a609425ff26ecd9591114e1846ccb5
gaslux_distribution_capabilities.py 9ce3e59963194267c9a133efc6b41ae0ecac3025fea4f79b481b4120a6f61c6f
gaslux_q4os_preflight.py        412620b34d5d23cca66d1c6ee38a5cb1a2131bd2bb56feb23c5aa4b9f90ba3e9
gaslux_cachyos_preflight.py     2c2c1aa2b3d75f2c4ddd9d51eabb5200c6d055d6239ba9327ae43b74d1872d51
gaslux_bazzite_preflight.py     a06f705809d39f9b6561e97b68733d7cde0e1e69e941ea113fa0f5fdadfbb609
gaslux_q4os_calamares_adapter.py ac9d214c72735a9da4cdf00dc060c0211c12cf92c284b2b56b8604ecbeda1eb8
gaslux_cachyos_pacman_policy.py 0789ea187b2196fed61d4305f42cdb55b6c8e21a319e343f9ad717039bddbab3
gaslux_bazzite_bootc_adapter.py 1283714859886e329112a380379e7f2e9b0a3974c5641e0438009d3635648d27
gaslux_nobara_calamares_adapter.py 3cc961465e92f77b36e12ec0b8df89903c8dd8d7739001b108f73dd690092d4b
test_secure_boot_distributions.py 875cb89d9b0b1318ac4e526383a2d1d29ed15dc8eb386fa0343ded72854d15ea
Bazzite secure_boot.der (fetched 2026-12-29) 4e5c68474cb133fd8984d9599762cece9100c3e6cd8a9709aeaabd85dd9e70d1
```

No GitHub Actions run ID or VM artifact exists for this branch yet; CI/VM
evidence must be recorded after the PR is opened. Nothing in this document is
a production certification or physical-hardware authorization.
