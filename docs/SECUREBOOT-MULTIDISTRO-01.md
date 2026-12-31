# SECUREBOOT-MULTIDISTRO-01 — distribution-specific Secure Boot contracts

Branch: `fix/secureboot-multidistro-01` (draft PR #763), reconciled by merge
with current `main` `a9d3e9c8415cca0641a760f3c5458bf2a66afcec` (2026-12-31),
which includes merged PR #757, #758, #760, #764 and #779. The merge was clean
(local commit `fc9667d2`) and retains the public GASLUX naming from #779.
This branch is the canonical replacement for draft PR #759; the protected
#759 branch is not modified.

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
  revocation state. Guest observations carry
  `collectionTrust="guest-observation-not-authenticated"` and are never treated
  as proof of collector authenticity. The observation payload does not carry a
  runtime receipt. Verification requires the separate trusted host lifecycle
  report and extracts the existing `gaslux-vm-transaction-binding-v1` receipt
  from its already-verified host transaction binding (`host_runtime_receipt()`).
  The receipt must match the observation's 32-hex `transactionId`. Observation-
  supplied receipt fields, forged digests, mismatched transactions, unverified
  host bindings and `guest_authenticated != false` all fail closed. Every
  backend adapter accepts `secure_boot_host_report` from the host boundary and
  refuses an observation without it when Secure Boot is active.
- `assets/live/gaslux_secure_boot_workflow.py` — operational enrollment and
  post-reboot verification with explicit user confirmation tokens. Automatic
  firmware key resets are never supported. Post-reboot verification requires
  the separate host lifecycle report; the guest observation cannot supply the
  runtime receipt.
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
Every observation is untrusted guest data and cannot carry the runtime
receipt. Acceptance requires a separate trusted host lifecycle report whose
already-verified transaction binding supplies the runtime receipt, matching
the observation's transaction ID; measured values, chain proof and trust-
baseline comparison must still agree. Compatibility checks reject an
observation-supplied receipt, missing host report, unverified host binding,
mismatched transaction, forged digest or `guest_authenticated != false`. A
self-computed collector digest is not proof of authenticity. Changing a
top-level boolean without matching measured evidence is rejected.
Every adapter calls `assert_observation_matches_plan()` before assessment, so an
active Secure Boot plan cannot use a disabled-Secure-Boot or BIOS observation,
and a disabled plan cannot use an enabled observation.
Microsoft UEFI CA trust, shim vendor trust, MOK enrollment and custom firmware
keys are separate mechanisms and are never encoded as each other. Every result
keeps `writeAuthorized=false`, `firmwareTrustModified=false`,
`automaticEnrollment=false`, `bitlockerSuspended=false`, `tpmCleared=false`.

Admission levels are separate (`secure_boot_admission()`):
`upstreamSupport`, `implementedSupport`, `laboratoryVerified`,
`productionCertified`. Nobara, Bazzite and CachyOS have
`laboratoryVerified=true` bound to recorded disposable-VM lifecycle runs
(`52895746263`, `52888984795`, `52895746236`); their
`productionCertified` and `productionEligible` values stay false, as they do
for every non-Mint/Zorin distribution. Q4OS and Pop!_OS stay
`laboratoryVerified=false`: the real OVMF workflow verifies reusable signed
artifacts and a signed update boot, and the Q4OS lab lifecycle run
`52835745484` passed update and rollback, but the lab report has only a lab
transaction ID and no product `owned_image_chain`. Q4OS production admission
stays closed until that product binding exists. Mint/Zorin retain existing
production behavior.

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
- Windows UI and shared validators remain owned by AGY-1. The empty-authority
  correction is merged in PR #757 on current main. This branch reconciles with
  that merge and records `ac04Satisfied=true` and `ac05Satisfied=true` for the
  shared-validator correction; this branch does not edit those validators.
- Native execution paths remain owned by AGY-1: the existing disposable VM
  lifecycle runner (`gaslux_vm_lifecycle_runner.py`), the Nobara VM lifecycle
  path (`gaslux_nobara_vm_lifecycle.py`) and existing backend adapters. Per
  merged PR #757, Q4OS and Bazzite remain blocked before destructive steps in
  `libertix-install-main.sh` until their native executors are wired; this
  branch does not add a duplicate executor or standalone abstraction.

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
4. Latest focused suite: `test_secure_boot_distributions.py`,
   `test_secure_boot_chain.py` and `test_multidistro_runtime_gates.py` **84
   passed** after the independent host-report receipt boundary and main merge.
   The suite includes rejection of an observation-supplied receipt, missing or
   unverified host reports, transaction mismatches and self-authenticated
   receipts. `ruff format --check` and syntax checks pass on changed Python
   files.
5. YAML parse and `bash -n` on every workflow run block: **PASS**.
6. Official Debian trixie package index resolution checked locally for
   `shim-signed`, `grub-efi-amd64-signed`, `grub-efi-amd64-bin`,
   `linux-image-amd64`, `linux-image-cloud-amd64` and their signed kernel
   packages; verified the RT kernel disables EFI runtime (`EFI_DISABLE_RUNTIME`),
   so the update test uses the signed cloud kernel instead.

## Focused firmware validation and evidence matrix

| AC | Status | Evidence and gaps |
|---|---|---|
| AC01 | Verified in docs | Official URLs and versions above checked 2026-12-29. |
| AC02 | Reused | Existing chain verifier, Mint/Zorin chain, #601/#644 Nobara EFI/backend, Q4OS Calamares adapter, Bazzite bootc, CachyOS pacman, Pop distinst contracts remain in place. |
| AC03 | PASS | Capability admission levels separate upstream/implemented/lab/production; legacy capability metadata preserved; Mint/Zorin unchanged. |
| AC04 | PASS (reconciled) | PR #757 is merged on current main with the complete empty-authority correction; branch merged current main and records `ac04Satisfied=true` without editing shared validators. |
| AC05 | PASS (reconciled) | Same merged PR #757 reconciliation; branch records `ac05Satisfied=true` and does not relax production gates. |
| AC06 | PARTIAL (collector, OVMF and lab retrieval; product end-to-end unproven) | Collector measures real efivars/chain proof, rejects forged booleans and never carries the runtime receipt in the observation payload; verification extracts the receipt from the separate trusted host lifecycle report. OVMF workflow measures SecureBoot/SetupMode/lockdown in guest. Finding (a) on `a86195ec` (receipt bound only by transaction ID) is fixed in code: the host report must carry a mandatory `secure_boot_observation_binding` (observation digest + candidate/media/firmware/transaction tuple + launched firmware mode/Secure Boot capability) exported by `gaslux_vm_lifecycle_runner.py` over a caller-supplied observation file (retrieval over a host-controlled channel is a trusted-input requirement; the runner does not fetch it from the VM). `_measure_q4os` now requires explicitly installed `dpkg` status (`install ok installed`/`hold ok installed`) for `shim-signed`, `grub-efi-amd64-signed` and one of `linux-image-amd64`/`linux-image-cloud-amd64`, and verifies the exact `dpkg-query -S` owner package of the signed shim and GRUB files while keeping signature verification separate (review findings SB-763-Q4OS-01/02, unit-tested; no VM run yet with this change). AC06 end-to-end remains unproven; the Q4OS lab wires serial retrieval with a lab transaction ID only and has no product `owned_image_chain` (see the 2026-12-31 update). |
| AC07 | PASS (laboratory VM only) | Nobara shim/MOK/EAC rules, pinned CA fingerprints, package minima and procedure tested. Real signed ISO/MOK OVMF lifecycle passed in run `52895746263` on head `447b05ed`; that head differs from current HEAD `54775ebb` only in this document (see 2026-12-31 update). Not production certification. |
| AC08 | PARTIAL (contract + real OVMF artifacts + lab lifecycle; product trust binding unresolved) | Q4OS Debian shim/kernel, Microsoft 2011/2023 runtime observation, EFI directory identity and fallback refusal tested. OVMF run `52579240425` explicitly measured `SecureBoot=1`, `SetupMode=0` and lockdown, rejected a tampered GRUB with `Verification failed: (0x1A) Security Violation`, and booted the signed Debian cloud kernel update under enforcement. Q4OS lab run `52835745484` passed a pinned-OVMF kernel update (`6.12.117-1` to `6.12.123-1`) and rollback with guest-reported `SecureBoot=1`/`SetupMode=0`; run `52835745404` records the OVMF enforcement artifacts. These are lab-only: the Q4OS observation is not bound to a product `owned_image_chain` transaction. |
| AC09 | PASS (laboratory VM only) | Bazzite UBlue key pin, official key download check, enrollment procedure, atomic deployment/Btrfs/fallback checks and update persistence semantics tested. OVMF run `52579240425` enrolled the official Universal Blue certificate into OVMF `MokList`; real Bazzite bootc install/update/rollback under Secure Boot passed in run `52888984795` on head `c27e332d`. Between `c27e332d` and current HEAD `54775ebb` only Nobara helper/harness files and docs changed; the Bazzite workflow and backend are unchanged. Not production certification. |
| AC10 | PASS (laboratory VM only) | CachyOS sbctl custom key preservation, local key custody, signing/hook persistence, Setup Mode authorization and EAC separation tested. Real pacman kernel update, post-update reboot and rollback passed in run `52895746236` on head `447b05ed`; that head differs from current HEAD `54775ebb` only in this document. Not production certification. |
| AC11 | PASS (contract + unit) | Pop!_OS rejects active Secure Boot before provisioning; never auto-disables; contradictory observation tests cover adapters. |
| AC12 | PASS (unit) | dbx/revoked/unsigned/tampered/lost-trust cases rejected; chain verifier tests also pass. |
| AC13 | PASS (contract) | Result contract preserves PK/KEK/db/dbx, unrelated MOK, Windows Boot Manager, BCD, WinRE and BitLocker/TPM boundaries; no real Windows boot in this focused pass. |
| AC14 | PASS (existing tests) | `test_secure_boot_chain.py` and legacy capability compatibility pass; Mint/Zorin path unchanged. |
| AC15 | PASS (laboratory VM only) | Run `52579240425` passed positive enforcement, tampered-GRUB explicit rejection, disabled control, signed kernel update boot and Bazzite MOK enrollment. Real Nobara, Bazzite and CachyOS disposable-VM lifecycles passed on 2026-12-31 (see update); Q4OS lab runs `52835745484` and `52835745404` passed lab update/rollback and OVMF enforcement, but remain lab-only with product trust binding unresolved. None is a production certificate. |
| AC16 | PASS (laboratory VM only) | Run `52579240425` booted a signed Debian cloud kernel package update with `SecureBoot=1` and lockdown after the original kernel, and verified the tampered image fails. Real Nobara, CachyOS and Bazzite kernel/OCI update, post-update reboot and rollback passed on 2026-12-31 (see update); Q4OS lab run `52835745484` passed a signed kernel update and rollback under pinned OVMF, but product binding remains pending. Not production certification. |
| AC17 | PASS | Capability admission and preflight/provisioning gates reflect actual prerequisites without relaxing production eligibility. |
| AC18 | PARTIAL (prepared; private Windows media available) | Bound observations, negative fixtures and policy matrix are ready for AGY-2 genuine Windows acceptance. Protected runs `51656318600`, `51454444033` and `52632635771` downloaded and verified the private Windows base image; run `52632635771` on `main` `955f7c7` passed the baseline gate (`baseline_verified=true`, `full_lifecycle_verified=false`, artifact `18192917671`). No genuine Windows/Nobara dual-boot acceptance is claimed. |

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

Real run ID and artifact digest:

- Evidence run `52579240425` on commit
  `f5cdedc8c9e123f3263e00b4d35f47445c519697`: both jobs passed; artifact
  `ovmf-secureboot-q4os-evidence` id `18168178722`, size `2293870` bytes,
  digest `sha256:5fddc99d8d8e91592e60d4c00892c28b0aedbe95d4dba403f61d44a534953cc3`.
- Positive boot measured `GASLUX_FIRMWARE_SECUREBOOT=1`,
  `GASLUX_FIRMWARE_SETUPMODE=0` and kernel lockdown `[integrity]` for real
  Debian trixie signed shim, GRUB and kernel.
- Tampered GRUB (one byte changed inside the hashed `.sbat` section padding,
  keeping the PE structurally valid) was rejected with explicit
  `Verification failed: (0x1A) Security Violation` and no guest boot marker.
  The same tampered image booted when Secure Boot was disabled in the control
  run, proving the rejection came from firmware/shim enforcement.
- A signed Debian `linux-image-6.12.117+deb13-cloud-amd64` package update
  booted as the active kernel with `SecureBoot=1`, `SetupMode=0` and lockdown.
  (The RT kernel was not used because it sets `CONFIG_EFI_DISABLE_RUNTIME`.)
- The official Universal Blue `secure_boot.der` key (pinned SHA-256) was
  enrolled into OVMF `MokList` using `virt-fw-vars --add-mok`; shim exposed
  `MokListRT` and the guest observed its SHA-256 under Secure Boot.
- The contracts job ran the focused distribution suite, existing chain tests,
  and verified the official Bazzite key SHA-256.

Not yet executed by this run: actual Q4OS live/Calamares installation, full
Bazzite bootc installation/update/rollback, Nobara signed chain plus MOK
enrollment, CachyOS sbctl signing/update persistence, Pop!_OS guest rejection,
and Windows dual-boot acceptance. Run `52579240425` predates the independent
host-report receipt boundary; it remains accepted laboratory progress for the
OVMF firmware enforcement evidence, while the new boundary is covered by the
local/CI contract suite. AGY-1 native execution paths are reused for host
reports and backend admission; merged PR #757 currently blocks Q4OS/Bazzite
native executors before destructive steps, and no duplicate executor or
standalone abstraction was added. No production certification or
physical-hardware authorization is claimed; every non-Mint/Zorin admission
stays closed.

## Update 2026-12-30 UTC: host binding (AC06) and Q4OS kernel baseline

Base: PR #763 head `a86195ec08f8f809702b4cecf647598b2edad2f9`.

**AC06 host binding (finding a).** `assets/live/gaslux_secure_boot_compat.py`
now requires the trusted host report to contain
`secure_boot_observation_binding` (schema
`gaslux-secure-boot-host-binding-v1`). It has an exact key set, the SHA-256 of
the canonical observation, `candidateSha256`, `mediaSha256`,
`firmwareConfigurationSha256`, `transactionId` (it must equal the receipt
`recovery_run_id`), `firmwareMode` and `secureBootCapable`. Observations with
the same transaction but a different digest, a missing or partial binding, any
tuple mismatch, a firmware mode that contradicts the host launch, or
`secureBootEnabled=true` on a non-`secboot` launch are rejected.
`auto_tests/tools/gaslux_vm_lifecycle_runner.py --secure-boot-observation`
exports the binding over a caller-supplied observation file, using the
host's own ISO SHA-256, candidate head, and the OVMF code and VARS copies QEMU
launched. It uses the verified host transaction binding and refuses to export
a binding when the observation's tuple differs. The adversarial tests are in
`auto_tests/tests/test_secure_boot_distributions.py`.

*Correction (2026-12-30 UTC, after review of `0f1c14a8`).* An earlier
version of this section said the runner exports the binding "from its own
host capture". That overstated it. The runner hashes whatever observation
file it is given; it does not retrieve the file from the VM. Retrieval over
a host-controlled channel is a **trusted-input requirement** on the caller,
and AC06 remains **unproven end to end** until a real VM run retrieves the
observation that way and binds it in the same run.

Limits:
- The product runner path (`gaslux-agent-lifecycle-research.yml`
  `full-installed-lifecycle`) is gated to `main` and `bot/gaslux-pins-*`,
  so it cannot run from this draft PR. The private Windows media exist and are
  used by authorized protected runs `51656318600`, `51454444033` and
  `52632635771`. The Q4OS lab wiring below is the only real-VM exercise on
  this branch.
- `candidateSha256 = sha256("gaslux-candidate-head:<40-hex HEAD>")` is a new
  convention, and observers must use it.
- `secureBootCapable` comes from the host's OVMF `secboot` code image name.

**Q4OS lab-only kernel baseline.** Run `52620094942` (workflow
`gaslux-q4os-live.yml`, head `a86195ec`) booted the installed target with
`SecureBoot=1`/`SetupMode=0`/lockdown. However, the shared installer had
already installed the newest kernel, `6.12.122-1`, so the APT update changed
no boot-chain package.

Evidence from a disposable `debian:trixie` container on 2026-12-29/30 UTC, with
signed InRelease for trixie, trixie-updates and trixie-security verified using
`debian-archive-keyring.pgp`:
- `linux-image-cloud-amd64` has two versions: `6.12.117-1` (trixie/main) and
  `6.12.122-1` (trixie-security).
- The ABI package `.deb` SHA-256 values are
  `e9893e5295d0549b8852611f12a4b8b5f6cc4b8128dcc2086b9847793b904ab7` (117) and
  `6eb2c0723f3f45efc42ffdc17b030d323927eeead36f9fde107d7b640fa3a27c` (122).
- With the preference `Package: linux-image-cloud-amd64 / Pin: version
  6.12.117-1 / Pin-Priority: 1001`, the installer's own signed-chain
  `apt-get install` resolved and installed `6.12.117-1` (rc 0).
- After removing the pin, the lab's
  `apt-get install --only-upgrade linux-image-cloud-amd64 shim-signed
  grub-efi-amd64-signed` simulation upgraded to `6.12.122-1` and installed
  `linux-image-6.12.122+deb13-cloud-amd64`.
- Plain `apt-get upgrade` holds the kernel back because the ABI package has a
  new name.
- `shim-signed` and `grub-efi-amd64-signed` each have a single version, so the
  delta is kernel-only.

`auto_tests/tools/gaslux_q4os_vm_lifecycle.py --baseline-kernel-version` and
the `workflow_dispatch` input `baseline_kernel_version` work as follows:
- The lab seed's `run_logged` wrapper (not the shared installer) writes that
  pin into the disposable target immediately before the installer's
  `apt-get update`.
- After the install, the seed checks the installed version, emits
  `GASLUX_RECEIPT_INSTALL_BASELINE_PKG`, and removes the pin. If the pin is
  absent, the version is wrong, or the pin cannot be removed, the install
  fails.
- The harness requires `PKG_BEFORE` to equal the baseline, and requires
  `PKG_AFTER` and the kernel ABI to change.
- The default behaviour (no input) is unchanged.

No production writer, preflight, catalog or installer file changed. A
focused VM run with this baseline has not been executed. The pinned version
disappears from trixie/main at a future point release; the seed then fails
closed.

## Update 2026-12-30 UTC (later): run 52644916667, review of `0f1c14a8`

**Focused run.** [Actions run 52644916667](https://github.com/LMhdez/gaslux/actions/runs/52644916667)
(`gaslux-q4os-live.yml`, `workflow_dispatch`, head `0f1c14a8`,
`baseline_kernel_version=6.12.117-1`, KVM) failed at rollback. The facts
below come from the `q4os-native-lifecycle-evidence` artifact (summary plus
serial logs), not from the job status:
- The install receipt has `BASELINE_PKG=6.12.117-1`, and the phase-1 log
  shows `linux-image-6.12.117+deb13-cloud-amd64` fetched from trixie/main.
- The installed target booted through `Boot0004 Gaslux-Q4OS` (shim) with
  `SecureBoot=1`, `SetupMode=0` and lockdown `[integrity]`. However, the
  **running kernel was `6.12.122+deb13-amd64`**, the live image's generic
  kernel, which outranks the pinned cloud baseline in GRUB. The baseline
  6.12.117 kernel was installed but **never booted**.
- APT update moved `linux-image-cloud-amd64` from `6.12.117-1` to
  `6.12.122-1`. Shim and signed GRUB were unchanged.
- The post-update reboot under Secure Boot (`SecureBoot=1`, `SetupMode=0`)
  ran the newly installed signed `6.12.122+deb13-cloud-amd64`.
- Rollback failed (`ROLLBACK_RC=1`): "Refusing to delete Boot0004: does not
  match owned Gaslux-Q4OS entry".

What this run proves: after a signed kernel package was delivered by an APT
update, the target booted with guest-reported `SecureBoot=1`/`SetupMode=0`.
Firmware enforcement was **not** independently verified by the host in this
run. What it does **not** prove: a running 6.12.117 to 6.12.122 transition.
The harness now records `firstBoot.ranBaselineKernel` instead of implying it.

*Lab-only GRUB baseline (review of `cf44b340`, 2026-12-30 UTC; not yet run in a VM).*
GRUB would otherwise boot the newer live generic kernel. With
`--baseline-kernel-version`, the lab seed script (not the shared installer)
selects the pinned kernel as follows:
1. It reads the cloud metapackage's `Depends` to find the baseline ABI and
   requires `/boot/vmlinuz-<ABI>`.
2. It requires exactly one generated GRUB menuentry id
   `gnulinux-<ABI>-advanced-<root>` under the single
   `gnulinux-advanced-<root>` submenu. It never selects by index.
3. It writes `/etc/default/grub.d/99-gaslux-lab-baseline.cfg` with
   `GRUB_DEFAULT="<submenu>><entry>"` and runs `update-grub`.
4. It requires grub.cfg to carry that default. Otherwise the install fails
   closed.

The run is then gated on the running kernels:
- First boot must run exactly that ABI (`uname -r`).
- The in-guest update removes the override before APT, re-runs `update-grub`
  and requires that grub.cfg no longer defaults to an explicit `gnulinux-` id.
- The post-update reboot must run exactly the ABI the upgraded metapackage
  depends on. An installed package alone does not count as booted.

**Rollback root cause and fix.** In signed-chain mode the owned NVRAM entry
targets `\EFI\Gaslux-Q4OS\shimx64.efi`, and the owner marker records that
loader. `rollback_q4os_efi_or_die` matched NVRAM only against
`grubx64.efi`, so it refused its own entry. This failed closed: nothing was
deleted. Earlier signed-chain runs never reached rollback. The fix makes
`assets/live/gaslux-q4os-install.sh` match the validated `owner_loader`.
`auto_tests/tests/test_q4os_efi_rollback.py` replays the real
`efibootmgr -v` line under a stubbed `efibootmgr`:
- the owned shim entry is deleted;
- a loader that differs from the owner record is refused;
- the test fails without the fix.

*Review of `8d479a56` and `cf44b340` (2026-12-30 UTC).* The marker was also
trusted for ESP identity, and an exact block-level clone preserves the
partition number and PARTUUID.

At install time, the owner marker now records the ESP's partition number,
PARTUUID, disk GPT GUID, start sector and byte size. Install requires the
disk GUID to be that of the preflight-selected `WINDOWS_DISK`.

Rollback independently resolves the ESP mounted at the rollback target
(`realpath`, `findmnt --mountpoint`, then `lsblk PARTN,PARTUUID,PTUUID,START,SIZE`).
It requires the full tuple to equal the marker. It also requires these to be
unique:
- the PARTUUID must resolve, via uncached `blkid -t`, to exactly one device,
  and that device must be the mounted one;
- the disk GPT GUID must appear on exactly one disk.

Otherwise rollback refuses before any NVRAM or ESP mutation. A marker
without the disk identity, written by an older install, is refused as well.
Tests cover nine refusals, each asserting the specific reason, no
`efibootmgr` call and the marker kept:
- a cloned marker on a different ESP;
- another partition number;
- different start sector or size;
- a different disk GUID;
- an attached exact clone (duplicate PARTUUID and disk GUID);
- only the disk GUID duplicated;
- the PARTUUID resolving to another device;
- a legacy marker;
- no ESP mounted.

Q4OS remains experimental and is not in the catalog.

**PR-triggered default.** Automatic [run 52644733572](https://github.com/LMhdez/gaslux/actions/runs/52644733572)
(`pull_request`, head `0f1c14a8`, no pin) failed as expected with "No signed
boot/kernel package update occurred", because a newest-only install leaves
nothing to upgrade. `pull_request` runs now pin `6.12.117-1` so that the
failure is not misleading. `workflow_dispatch` keeps an empty input meaning
newest. Once Debian drops the version from trixie/main, the seed fails closed
with an explicit baseline message.

**Serial-retrieved Secure Boot observation (finding: runner does not
retrieve).** `gaslux_q4os_vm_lifecycle.py --secure-boot-observation <HEAD>`
works as follows. It is on by default for `pull_request` runs and available as
the `secure_boot_observation` input for dispatch.
1. In the phase-2 Secure Boot-enforced boot, the guest runs the existing
   `gaslux_secure_boot_observer.py observe`.
2. The guest streams the observation JSON as base64 between markers on the
   serial console of the QEMU process the host launched. The host reads that
   stdout itself; the guest never reports a path.
3. The host requires exactly one marker pair, clean base64 and a matching
   SHA-256. It then writes `secure-boot-observation.json`.
4. The host calls the runner's `secure_boot_observation_host_binding` with
   values it owns: the ISO SHA-256, the candidate HEAD, the OVMF code and
   Secure Boot VARS template it launched, and a fresh lab transaction ID. The
   candidate HEAD is `git rev-parse HEAD` of the tree actually executed (the
   merge commit on `pull_request`). The same value is recorded as `revision`
   in `input.txt`.
5. The host checks the observer's `secureBootEnabled` for consistency with
   the first-boot efivar. **Both values are guest-originated**, so this is
   consistency, not enforcement proof. The serial digest proves transport
   only. The summary reports `retrievalBinding` separately from enforcement.
6. The same run probes the production verifier:
   - the full `verify_observation_evidence` must **refuse** the lab report,
     because there is no `owned_image_chain`/product transaction binding;
   - the verifier's own `host_observation_binding`, its digest and its tuple
     checks must accept the exported binding.
7. **Host-side enforcement control** (`secureBootEnforcement`). Before
   phase 2, the host boots three throwaway VMs, all with the same OVMF
   `secboot` code. The control disk is a raw FAT disk at a fixed PCI slot.
   - Positive control: the verified ISO's signed `EFI/BOOT/BOOTX64.EFI`, on a
     copy of the exact Secure Boot VARS image that phase 2 then uses.
   - Negative control: a one-byte-tampered copy of that loader, on the same
     VARS.
   - Secure Boot off control: the same tampered bytes on the key-less
     `OVMF_VARS` template (Secure Boot off).
   - The host pairs each control-slot `BdsDxe: loading BootNNNN ... from <path>`
     event with the next outcome for the same option and path.
   - Enforcement is `VERIFIED-BY-HOST-NEGATIVE-CONTROL` only if all three
     hold:
     - every positive attempt is `starting`;
     - every negative attempt is `failed to load ... -- rejected probably by
       Secure Boot`. This is OVMF `PlatformBmPrintScLib`'s explicit
       attribution, emitted only for `EFI_SECURITY_VIOLATION` or a load-time
       `EFI_ACCESS_DENIED` from image verification. A bare `Access Denied` is
       not accepted;
     - every Secure Boot off attempt of the tampered image is `starting`,
       which shows the refusal is signature verification and not a corrupt
       image.
   - Anything else is `UNVERIFIED`: an untied event, a timeout, a refusal of
     another device, a later started attempt, or a control setup error. An
     `UNVERIFIED` result does not fail the run, but it must not be reported
     as enforcement.
   - The verdict is firmware output from a VM the host launched, not a
     guest-OS claim. It proves the firmware configuration enforces signature
     checks. It does not by itself prove which binaries phase 2 loaded.

Limits:
- The transaction ID is a lab value, not a product
  `host_transaction_binding`, and the guest stream is unauthenticated until
  the host binds it.
- AC06 product admission end to end is therefore still unproven.
- No VM run with this wiring has executed yet. The `BdsDxe: loading` and
  `starting` lines are confirmed on this runner's OVMF (run `52644916667`
  serial logs). The failure line and its Secure Boot suffix come from edk2
  `OvmfPkg/Library/PlatformBmPrintScLib/StatusCodeHandler.c`, but have not
  yet been observed on this runner. If they differ, the result is
  `UNVERIFIED`, never a false pass.
- `_measure_q4os` queries `linux-image-amd64`, while the lab boot chain uses
  `linux-image-cloud-amd64`, so `artifactsVerified` may be false. The run
  reports this rather than masking it.

## Update 2026-12-30 UTC: run 52651202218 at a05df095

[Run 52651202218](https://github.com/LMhdez/gaslux/actions/runs/52651202218) was a `workflow_dispatch` of `gaslux-q4os-live.yml` on head `a05df09560be972189f6a1e1f5736ba2f0f2b7e3`, with `baseline_kernel_version=6.12.117-1` and `secure_boot_observation=true`. The job concluded `failure`. The results below are read from the `q4os-native-lifecycle-evidence` artifact, not from the job status. The auto `pull_request` run 52651200671 on the same head failed with the same error.

| Gate | Result | Evidence |
| --- | --- | --- |
| Install (lab baseline) | PASS | `baselinePkg=6.12.117-1`, `baselineAbi=6.12.117+deb13-cloud-amd64` |
| First boot ran the baseline ABI | PASS | `uname -r` = `6.12.117+deb13-cloud-amd64`; GRUB entry `gnulinux-6.12.117+deb13-cloud-amd64-advanced-28586833-...`; `SecureBoot=1`, `SetupMode=0`, lockdown `[integrity]` (guest-reported) |
| Update | PASS | `linux-image-cloud-amd64` `6.12.117-1` to `6.12.122-1`; override cleared; expected ABI after update `6.12.122+deb13-cloud-amd64`; shim unchanged at `1.51~1+deb13u1+16.1-2~deb13u1` |
| Post-update reboot ran the updated ABI | PASS | `uname -r` = `6.12.122+deb13-cloud-amd64`; `SecureBoot=1`, `SetupMode=0` (guest-reported) |
| Rollback | PASS | `GASLUX_RECEIPT_ROLLBACK_RC=0`. The rollback refuses before any NVRAM change unless the mounted ESP's identity matches the marker exactly, so RC=0 means the identity matched |
| Enforcement control, positive | PASS | signed ISO loader: `BdsDxe: loading` then `starting Boot0001` |
| Enforcement control, negative | FAIL | tampered loader, same Secure Boot VARS: `failed to load Boot0001 ...: Access Denied` with **no** `-- rejected probably by Secure Boot` suffix |
| Enforcement control, Secure Boot off | PASS | same tampered loader on key-less VARS: `starting Boot0001` |
| Enforcement verdict | **UNVERIFIED** | The negative control lacks the required explicit suffix |
| Secure Boot observation binding | **FAIL** | `Observer SecureBoot=None contradicts first-boot efivar '1'` |

Root causes:

1. **Observation binding: a real observer defect.**
   - `gaslux_secure_boot_observer.py` read `SecureBoot`, `SetupMode`, `PK` and `KEK` under the image security database GUID `d719b2cb-...`.
   - Those are EFI global variables (`8be4df61-...`). Only `db` and `dbx` use `d719b2cb-...`, and the MOK lists use the shim GUID `605dab50-...`.
   - The artifact shows `secureBootEnabled=null`, and the `SecureBoot`/`SetupMode`/`PK`/`KEK`/MOK hashes are the empty-input SHA-256.
   - The unit fixture had written every variable under the db GUID, so it mirrored the bug.
   - Fix (local, pending review): a per-variable vendor-GUID map in `_read_variable`, a corrected fixture, and a regression test. 125 focused tests pass in a disposable `python:3.12-slim-trixie` container.
2. **Negative control: firmware version, not a harness defect.**
   - The `-- rejected probably by Secure Boot` suffix was added by edk2 commit `0d472346df` on 2025-06-10, first released in `edk2-stable202508`.
   - The runner's OVMF predates it, so its refusal line ends in a bare `Access Denied`.
   - The control correctly refuses to accept that, so enforcement stays `UNVERIFIED` on this firmware.
   - Proposed but not implemented: a pinned, hash-verified OVMF build that is `edk2-stable202508` or newer, lab-only.

AC06 product admission end to end remains unproven.

Follow-up review fix:
- The observer read `MokListX`, which is boot-services-only, so the OS never sees it.
- shim mirrors the MOK lists to the OS only as `MokListRT` and `MokListXRT`. The observer now reads only those two names, for both revocation and hashing.
- The boot-services-only names `MokList` and `MokListX` were removed from the variable map, so they cannot be read by mistake. The dead `MokList` fallback was also removed.
- A regression test enrols the same certificate in `MokListRT` and `MokListXRT` and requires `revoked=True`. A fixture with only the boot-services names reports nothing revoked.
- Audit of the other MOK names:
  - The observer reads no `MokSBState*` variable.
  - `gaslux-secureboot-ovmf.yml` tries `MokList` before `MokListRT`. At runtime only `MokListRT` exists, so that loop already falls through to the runtime name, and it is left unchanged.

## Update 2026-12-30 UTC: lab-only pinned OVMF for the enforcement control

`gaslux-q4os-live.yml` now runs every QEMU phase and all three enforcement controls on a pinned Debian firmware package, `ovmf-generic` `2026.11+ds-1`. This is edk2 `stable202508` or newer, so it includes commit `0d472346df`, which adds the explicit Secure Boot suffix to refusal messages.

Provenance and pinning:
- **Package authentication.** The `.deb` SHA-256 `8b00822d65102b902e0473dbe6e2902c774233f49fb860c19336a9639ee606b9` (SHA-1 `9d60f658aa190864a363e0ff70e71692a0bcbce3`) comes from the Debian forky `main/binary-amd64` Packages index. apt fetched that index through the signed `forky InRelease` in a disposable `debian:sid` container (2026-12-30 UTC).
- **Download.** The workflow downloads the exact `.deb` from `deb.debian.org`, falling back to `snapshot.debian.org/file/<sha1>`. It verifies the SHA-256 before use and extracts the package with `dpkg-deb -x`. Nothing is installed on the runner.
- **Firmware image hashes.** The extracted images must match these pinned hashes, and must not be symlinks:

  | Image | SHA-256 |
  | --- | --- |
  | `OVMF_CODE_4M.secboot.fd` | `c153060e516f1826b36eaeef843a41eb72ef60b7163d2cc1a8b9e57e8dfffe8d` |
  | `OVMF_VARS_4M.ms.fd` | `42ca3d90cbabb32c797f0253c26bead4bee9790f18cccf43993a88fa033ffa29` |
  | `OVMF_VARS_4M.fd` | `5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e` |

- **Harness.** `gaslux_q4os_vm_lifecycle.py --ovmf-dir` uses only these three files, with no fallback to the runner's firmware. It records their names, hashes and provenance in the `firmware` block of `lifecycle-summary.json`.
- **Scope.** Production paths, the product runner and the other workflows are unchanged.

Container pre-check (not a CI run):
- Setup: Ubuntu 24.04 `qemu-system-x86` (TCG), the Ubuntu `shimx64.efi.signed`, and a single-byte-tampered copy of it.
- Pinned firmware:
  - signed shim, Microsoft VARS: `starting`;
  - tampered shim, same VARS: `failed to load ...: Access Denied -- rejected probably by Secure Boot`;
  - tampered shim, key-less VARS: `starting`.
- Ubuntu 24.04's own OVMF gives the same results, except that the tampered refusal is a bare `Access Denied`, as in run 52651202218.

Enforcement remains `UNVERIFIED` until a `gaslux-q4os-live.yml` run with this firmware produces all three control logs.

## Update 2026-12-30 UTC: run 52656346768 at adab9d19 (pinned OVMF)

[Run 52656346768](https://github.com/LMhdez/gaslux/actions/runs/52656346768) was a `workflow_dispatch` of `gaslux-q4os-live.yml` on head `adab9d190da339907eb3219d0464ea47dc4ec594`, with `baseline_kernel_version=6.12.117-1` and `secure_boot_observation=true`. The job concluded `success`. The auto `pull_request` run 52656348066 on the same head also succeeded. All results below are read from the `q4os-native-lifecycle-evidence` artifact.

| Gate | Result | Evidence |
| --- | --- | --- |
| Firmware receipt | pinned-lab | Debian `ovmf-generic` `2026.11+ds-1`; CODE `c153060e...`, Secure Boot VARS template `42ca3d90...`, key-less VARS `5d2ac383...`; all equal the workflow pins |
| First boot ran the baseline ABI | PASS | `6.12.117+deb13-cloud-amd64` via GRUB menuentry id; `SecureBoot=1`, `SetupMode=0`, lockdown `[integrity]` (guest-reported) |
| Update | PASS | `6.12.117-1` to `6.12.122-1`; override cleared; shim unchanged |
| Post-update reboot ran the updated ABI | PASS | `6.12.122+deb13-cloud-amd64`, `SecureBoot=1`, `SetupMode=0` (guest-reported) |
| Rollback | PASS | `GASLUX_RECEIPT_ROLLBACK_RC=0` under the ESP-identity guard |
| Control, positive | PASS | signed ISO loader `e103c5d0...`: `loading` then `starting Boot0002` |
| Control, negative | PASS | tampered `d14bf15a...` on the same Secure Boot VARS: `failed to load Boot0002 ...: Access Denied -- rejected probably by Secure Boot` |
| Control, Secure Boot off | PASS | same tampered bytes on key-less VARS: `starting Boot0002` |
| Enforcement | `VERIFIED-BY-HOST-NEGATIVE-CONTROL` | All three outcomes come from host-read firmware serial output of VMs the host launched |
| Observation retrieval and binding | PASS | `observationSha256` `ff15c7c2...` equals the canonical digest of the retrieved observation. Candidate, media, firmware-configuration and transaction match. The observer reads `secureBootEnabled=true` and `setupMode=false` from the EFI global variables: raw SHA-256 values are `sha256(0x01)` and `sha256(0x00)`, and `MokListRT`/`MokListXRT` are now non-empty |
| Observer chain verification | NOT RUN | `evidence.chain.status=not-run`, `reason=chain_artifacts_missing`: the lab invocation omitted the required `--mok-manager`, so the shim/GRUB/MokManager chain verifier never ran; `artifactsVerified=false` |
| Full AC06 verifier | REJECTED (expected) | `trusted host report lacks the owned image chain`. This is a separate admission gate on the host report, distinct from the observer chain verification that did not run |

Limits:
- Enforcement is proven for this firmware configuration on the Q4OS ISO's own signed loader.
  - The VARS identity comes from the host, not the guest. The host launched every VM with the pinned CODE image (`OVMF_CODE_4M.secboot.fd`).
  - Phases 2 and 3 used the host-made `nvram-secure.fd`, a copy of the pinned Secure Boot VARS template `OVMF_VARS_4M.ms.fd` (SHA-256 `42ca3d90...`, recorded in the firmware receipt and in `firmwareConfigurationSha256`). Before phase 2, `virt-fw-vars` copied only the installed `Boot####`/`BootOrder` entries into it.
  - The positive and negative controls each used a fresh copy of that `nvram-secure.fd`, whose recorded SHA-256 is `6f89cad0...`.
  - The Secure Boot-off control instead used a copy of the keyless pinned template `OVMF_VARS_4M.fd` (`5d2ac383...`), not `nvram-secure.fd`.
  - The guest-reported `SecureBoot=1` is consistent with that configuration, but it does not establish which VARS image was used.
  - This run does not prove which binaries phase 2 loaded.
- The transaction ID is a lab value, not a product `host_transaction_binding`.
- `artifactsVerified=false`. Chain verification never ran (`chain_artifacts_missing`), because the lab observer invocation passed `--shim` and `--grub` but not `--mok-manager`. The follow-up commit passes `/boot/efi/EFI/Gaslux-Q4OS/mmx64.efi`, which phase 1 of this run copied into the owned directory.
  - Kernel signature verification may still report `kernel-unverified`, because the invocation supplies no Debian vendor certificate.
  - The observer also queries `linux-image-amd64`, while the lab uses `linux-image-cloud-amd64`.
- AC06 product admission end to end remains unproven, and Q4OS stays outside the stable catalog.

## PR state

The repository ruleset `gaslux-production-target-confinement` blocks updates
to `freebuff/9d131b7ae4e6b595d4ccc712` (the PR #759 head). The allowed `fix/**`
branch `fix/secureboot-multidistro-01` carries these commits and is open as
draft PR #763, referencing and keeping #759 draft; PR #763 remains draft.
Current main includes merged PR #757; the branch merged that main state and
records the shared-validator correction as satisfied. AGY-1 coordination for
Windows UI/runtime integration and native Q4OS/Bazzite executors remains the
integration owner; merged PR #757 blocks those backends before destructive
steps until AGY-1 wires the native paths. Native backend reuse is documented
in `docs/GASLUX_BACKEND_REUSE_MAP.md` and `docs/distro-backends/`; no duplicate
harness or abstraction was added.


## Update 2026-12-31 UTC: real distro lifecycle runs on head 447b05ed

All results below are read from workflow artifacts. They are laboratory VM
results on disposable disks and do not certify production support or change
the stable catalog.

- **Nobara** — run `52895746263` (`pull_request`, head
  `447b05ed1f0e03b9f6093808030b359e7353db3a`), artifact
  `nobara-live-boot-evidence` id `18302239159`, size `45056` bytes, digest
  `sha256:32c267f136c9de5196afb68f238696a865c75036be61f34777fe50f699bee034`.
  ISO `Nobara-44-Desktop-2026-12-11.iso` SHA-256
  `a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af`,
  KVM accelerated.
  - Install PASS. Official Nobara CA export and OVMF `MokList` enrollment
    found both pinned CAs (`97d9ba02...` EAC CA, `a36d9c67...` Secure Boot CA;
    `certificateCount=4`).
  - First boot PASS: installed root `/dev/vda4`, kernel
    `7.3.8-201.nobara.fc44.x86_64`, `SecureBoot=1`, `SetupMode=0`, lockdown
    `[none] integrity confidentiality`; distinct boot ID
    `67a47c3d-b346-4d3a-a4db-3daa4bb3d3ed`. The guest `nobara-eac-enroll --list`
    output reports both Nobara CAs enrolled.
  - Initramfs/GRUB regeneration PASS. DNF GPG-verified kernel upgrade changed
    4 RPMs: `kernel-core-7.3.8-201.nobara.fc44.x86_64` to
    `kernel-core-7.3.10-200.nobara.fc44.x86_64`.
  - Post-update reboot PASS: kernel `7.3.10-200.nobara.fc44.x86_64`,
    `SecureBoot=1`, `SetupMode=0`, new boot ID
    `99f4bfd8-35d8-4f79-88a1-e6f21c4def8c`.
  - EFI rollback PASS: `BOOTNEXT_CLEARED=true`, Windows Boot Manager first,
    rollback receipt RC=0. Full uninstall PASS: ownership-verified root
    partition 4 removed; Windows `bootmgfw.efi`, BCD, WinRE extents and
    `winre.wim`, and NTFS canary/SYSTEM preserved. Scope excludes an NTFS
    expand test.
  - Genuine Windows boot for Nobara was not executed in this lab run; this
    lab uses a synthetic Windows ESP. The private Windows media exist and are
    used by the protected lifecycle workflow (runs `51656318600`,
    `51454444033` and `52632635771`); run `52632635771` is a verified baseline
    only (`full_lifecycle_verified=false`).
  - Lab/harness fixes on this branch: install `gaslux_contract_utils.py` in the
    target helper set; copy the installed NVRAM `Boot####`/`BootOrder` entries
    into the MOK Secure Boot VARS; create the CA export directory after
    mounting the FAT volume; parse receipts that follow the shell integration
    escape prefix.
- **CachyOS** — run `52895746236` (`pull_request`, head `447b05ed`), artifact
  `cachyos-native-lifecycle-evidence` id `18301846617`, size `114309` bytes,
  digest
  `sha256:97f517f473bb99d3b0a6f5d8b4b69742abfa50674a2b8686de3fb718c3d707e6`.
  ISO `cachyos-desktop-linux-261123.iso` SHA-256
  `bb9d4c4091ef6445e78f1a67052d9d3f22bdff2608f3b2e226bac99bb0b708ec`,
  KVM accelerated. First boot ran `7.3.7-2-cachyos` with `SecureBoot=1` and
  `SetupMode=0`; `linux-cachyos` upgraded from `7.3.7-2` to `7.3.9-1`;
  post-update reboot ran `7.3.9-1-cachyos` with `SecureBoot=1` and
  `SetupMode=0`; rollback PASS; all `hostWindowsBaseline` checks true.
- **Bazzite Secure Boot probe** — dispatch run `52888984795`
  (`workflow_dispatch`, `secure_boot_lab=true`, head `c27e332d`), artifact
  `bazzite-secure-boot-probe-evidence` id `18297954141`, size `115664` bytes,
  digest
  `sha256:0cc32ed2f4e5ff9375c82db7958a6bf865045a1595d15f420235ea7bc206c809`.
  Boot 1, updated boot 2 and rollback boot 3 all PASS. Boot 1 digest
  `sha256:f8b965...` (boot ID `b22165f1...`), boot 2 digest
  `sha256:40c7b9...` (boot ID `9b9b2b13...`), boot 3 restored digest
  `sha256:f8b965...` (boot ID `1b385943...`). Each boot reported
  `SecureBoot=1`, `SetupMode=0`, kernel `7.2.7-ogc1.1.fc44.x86_64`, lockdown
  `[none] integrity confidentiality`, and the enrolled UBlue MOK list hash
  `d26a47b...`. Cosign verified both baseline and updated OCI digests; switch
  and rollback receipts were RC=0; Windows ESP was preserved. This probe uses
  OVMF Secure Boot with the lab-enrolled official UBlue MOK; it does not
  include a host negative-control enforcement proof.
- **Q4OS** remains laboratory-only; product (`owned_image_chain`) trust binding
  is unresolved, and no production admission is claimed for any
  non-Mint/Zorin distribution.

### Functional equivalence and admission boundary (2026-12-31)

- `447b05ed..54775ebb` changes only `docs/SECUREBOOT-MULTIDISTRO-01.md`. The
  Nobara and CachyOS lifecycle evidence on `447b05ed` therefore applies to the
  code at `54775ebb`; the later main merge only brings branding/public metadata
  from #779, and this branch's observer change does not touch either lifecycle.
- `c27e332d..447b05ed` changes only `assets/live/gaslux-nobara-install.sh` and
  `auto_tests/tools/gaslux_nobara_vm_lifecycle.py`. The Bazzite workflow and
  backend are unchanged, and the remaining diff to `54775ebb` is documentation
  only. The Bazzite Secure Boot probe evidence therefore applies to the
  unchanged Bazzite code.
- `secure_boot_admission()` now binds these laboratory runs to
  `laboratoryVerified=true` for Nobara, Bazzite and CachyOS, with the run ID,
  validated commit and artifact SHA-256. `productionCertified` and
  `productionEligible` remain false for every non-Mint/Zorin distribution,
  including those three. Q4OS and Pop!_OS stay `laboratoryVerified=false` until
  their complete required lifecycle and, for Q4OS, the product
  `owned_image_chain` trust binding exist.
- AC06 remains **partial/unproven for product admission**: the Q4OS lab's
  serial retrieval and host binding work, but the full verifier still refuses
  the lab report because it has no product `host_transaction_binding` and no
  `owned_image_chain`. No synthetic binding is added to pass that gate.

## Update 2026-12-31 UTC: reconciliation with main a9d3e9c and Q4OS AC06 status

- PR #763 was reconciled by merging `main`
  `a9d3e9c8415cca0641a760f3c5458bf2a66afcec` into
  `fix/secureboot-multidistro-01` in merge commit `fc9667d2` with no conflicts.
  Main includes the GASLUX branding/public delivery from #779. PUBLIC-01
  documentation and repository metadata are delivered separately through
  PR #780; this branch does not duplicate that work.
- Existing Q4OS laboratory evidence is reused, not rebuilt:
  - run `52835745484` (`q4os-native-lifecycle-evidence`): pinned lab OVMF,
    baseline kernel `6.12.117-1`, signed update to `6.12.123-1`, post-update
    boot with guest-reported `SecureBoot=1`/`SetupMode=0`, and rollback `PASS`;
  - run `52835745404`: OVMF enforcement artifacts (signed Debian
    shim/GRUB/kernel boot, tampered-image rejection, Secure Boot disabled
    control, signed update boot, and Bazzite MOK enrollment probe);
  - both remain laboratory-only. The full host-report verifier still rejects
    the Q4OS lab report because it lacks `owned_image_chain` and a product
    `host_transaction_binding`.
- `assets/live/gaslux_secure_boot_observer.py::_measure_q4os` now queries
  `linux-image-cloud-amd64` as well as `linux-image-amd64`, because the Q4OS
  lab chain uses the cloud metapackage. The focused observer test covers both
  package names. No VM run has executed with this observer change yet. The lab
  invocation still supplies no Debian vendor certificate, so kernel signature
  verification may remain `kernel-unverified`; this is reported, not masked.
- Q4OS AC06 product trust binding remains unresolved and fail-closed. The Q4OS
  lab uses a lab transaction ID only. Product execution for role `q4os` is
  still blocked: `release-config.json` has no pinned Q4OS ISO row, and
  `assets/live/libertix-install-main.sh` refuses `q4os-native` before
  destructive steps. Wiring the native Q4OS handoff into the product/lifecycle
  runner is AGY-1/lifecycle-owner work; this branch adds no synthetic binding
  and does not relax production admission.
- Focused post-merge checks: `test_secure_boot_distributions.py`,
  `test_secure_boot_chain.py`, `test_q4os_efi_rollback.py` and
  `test_q4os_vm_lifecycle_baseline.py` pass (128 tests). Tests that require
  optional local dependencies absent from this container (PyYAML for
  `test_multidistro_runtime_gates.py`; jsonschema for two
  `test_gaslux_vm_lifecycle_runner.py` cases) were not claimed as passed.

## Update 2026-12-31 UTC: independent review corrections (SB-763-Q4OS-01/02)

Independent review on exact HEAD `b0d9f9c7` requested changes on the Q4OS
observer (review `6573572856`). Both findings are fixed in
`assets/live/gaslux_secure_boot_observer.py`:

- **SB-763-Q4OS-01:** `_query_dpkg_installed` now reads `${Status}` and
  `${Version}` from `dpkg-query -W` and counts a package as present only for an
  explicit installed status (`install ok installed` or `hold ok installed`).
  Missing packages (nonzero exit), residual configuration entries
  (`deinstall ok config-files`) and partially installed packages
  (`half-installed`, `half-configured`, `unpacked`, `reinstreq`) no longer
  count as installation evidence even when a version is returned with exit 0.
  `shim-signed` and `grub-efi-amd64-signed` are required, plus at least one of
  the supported kernel package alternatives `linux-image-amd64` or
  `linux-image-cloud-amd64`.
- **SB-763-Q4OS-02:** signed shim and GRUB file ownership is now verified
  against the exact expected package name in the `dpkg-query -S` output for
  the expected file path; any other owner or a different path fails closed.
  The cryptographic shim/GRUB/kernel signature checks remain separate and
  unchanged.
- Regression tests in `auto_tests/tests/test_secure_boot_distributions.py` use
  a faithful `dpkg-query` stub and cover missing packages, removed packages
  with residual configuration, partially installed packages, incorrect
  ownership (wrong package and wrong path) and both legitimate kernel package
  alternatives. The prior stub that returned package output for unrelated
  queries was replaced.
- Focused suites (`test_secure_boot_distributions.py`,
  `test_secure_boot_chain.py`, `test_q4os_efi_rollback.py`,
  `test_q4os_vm_lifecycle_baseline.py`) pass: 134 tests.
- AC06 and AC18 remain explicitly unresolved until genuine product evidence
  exists. No synthetic transaction binding was added, production admission is
  unchanged and fail-closed, and earlier laboratory evidence is reused without
  a new VM run. Q4OS native handoff and pinned media remain coordination work
  with AGY-1/lifecycle owner.
