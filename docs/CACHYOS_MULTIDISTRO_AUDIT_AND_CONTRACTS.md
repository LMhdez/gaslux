# CachyOS Multidistro Audit & Contract Consolidation (A4)

**Scope:** Read-only offline contracts, forensic guards, and unit tests.
No production installer wiring, no `release-config.json` promotion, no
QEMU/physical-disk writes, and no authorization grants.

Base commit: `origin/dev` (`60840735d0527bc3381b1c6775d473ab349208b0`).

## Historical Open CachyOS PR Audit

All 9 PRs were inspected on 2026-12-25 via `gh pr view` (none updated within
the prior 30 minutes; none are Copilot PRs). None of the feature-branch files
existed in `origin/dev` prior to this consolidation.

| PR | Author | State / Updated | Head SHA | Base Branch | Classification | Rationale |
|---|---|---|---|---|---|---|
| `#358` | LMhdez | Draft / `2026-12-24T12:34:58Z` | `f59b1837` | `#349` branch | `HAS_UNIQUE_CHANGES` | Exact GRUB identity readiness (honestly unpinned), offline UEFI/ESP snapshot diff with FAT32 case-fold collision detection, and no-follow exact-child cleanup preview. Consolidated into `gaslux_cachyos_uefi_writeset.py`. |
| `#349` | LMhdez | Draft / `2026-12-24T10:02:51Z` | `097a8c16` | `#314` branch | `HAS_UNIQUE_CHANGES` | Source-pinned UEFI GRUB/ESP write-set deny-only model blocking `EFI/Microsoft`, `EFI/Boot`, `EFI/OEM`, `EFI/Recovery`, `EFI/Libertix`, and NVRAM/efibootmgr writes. Consolidated into `gaslux_cachyos_uefi_writeset.py`. |
| `#314` | LMhdez | Draft / `2026-11-22T14:11:29Z` | `7d55bd4a` | `#279` branch | `HAS_UNIQUE_CHANGES` | Linux `O_PATH` FD refusal (where `F_GETFL & O_ACCMODE == O_RDONLY` falsely appears readable) plus offline FAT32/ESP/ETW forensic contracts. `O_PATH` guard integrated into `gaslux_cachyos_handoff_auth.py` and `gaslux_cachyos_uefi_writeset.py`. |
| `#279` | LMhdez | Draft / `2026-11-21T12:42:44Z` | `cc700fca` | `#263` branch | `OBSOLETE_SUPERSEDED` | `CONFLICTING` merge state; 64-span BCD A/B evidence rules superseded/bounded on `dev` by `docs/CACHY_BCD_682_INDEPENDENT_RCA.md` and `auto_tests/tests/test_cachy_bcd_682_independent_rca.py`. |
| `#263` | LMhdez | Draft / `2026-11-23T10:32:11Z` | `8b82ecdf` | `fix/cachyos-configured-root-grant-binding-issue3` | `BLOCKED` | Post-pacstrap Windows 10 same-COW workflow blocked on CACHY-BCD-682 independent operational A/B proof (cannot be closed offline). |
| `#205` | LMhdez | Draft / `2026-11-19T17:46:06Z` | `b373e1f8` | `feature/cachyos-shared-cow-pacstrap-integrated-issue3` | `HAS_UNIQUE_CHANGES` | Fail-closed Ed25519 Archiso handoff verifier (`gaslux.*` cmdline binding, canonical JSON, detached 64-byte sig, non-symlink regular file reads). Consolidated and extended with explicit `bios/mbr` path in `gaslux_cachyos_handoff_auth.py`. |
| `#180` | LMhdez | Draft / `2026-11-20T07:14:36Z` | `c3f6e01c` | `#173` branch | `BLOCKED` | Read-only Windows EFI/BCD/WinRE hash verifier inside genuine Archiso QEMU guest; requires live disposable Windows 10 QCOW2 harness outside offline contract scope. |
| `#56` | Dinisiho | Draft / `2026-11-17T08:49:01Z` | `5827a7a2` | `feature/cachyos-windows-transaction-readonly-bridge` | `OBSOLETE_SUPERSEDED` | Early Windows guest evidence binding draft; superseded in `dev` by `Scripts/modules/Gaslux.CachyosWindowsEvidence.psm1` and `docs/CACHYOS_WINDOWS_RECOVERY_EVIDENCE.md`. |
| `#42` | Dinisiho | Draft / `2026-11-19T16:47:23Z` | `9726bc74` | `feature/cachyos-qemu-pacstrap-firstboot` | `HAS_UNIQUE_CHANGES` | Strict pacman `SigLevel` enforcement, HTTPS-only mirror filtering, and actual `pacman -Q` kernel/GRUB version-delta update checks. Consolidated into `gaslux_cachyos_pacman_policy.py`. |

## Upstream Official CachyOS Findings (2026-12-25)

1. **ISO Integrity & Signing** ([wiki.cachyos.org/cachyos_basic/download/](https://wiki.cachyos.org/cachyos_basic/download/)):
   - Official GPG key ID: `F3B607488DB35A47`
   - Primary fingerprint: `882DCFE48E2051D48E2562ABF3B607488DB35A47`
   - Signer UID: `CachyOS <admin@cachyos.org>` (`hkps://keys.openpgp.org`)
   - Detached `.iso.sig` and `.iso.sha256` files accompany official releases.
   - Wiki current ISO as of Nov 28, 2026: `cachyos-desktop-linux-261123.iso`
     (SHA-256 `bb9d4c4091ef6445e78f1a67052d9d3f22bdff2608f3b2e226bac99bb0b708ec`).
     Historical Gaslux CI tested `260809`
     (`959f6577f45e25ee9fd8c220fd221b08e4ea79412c7315c0f922dd6d86d5e33c`).
     Neither is promoted to `release-config.json`.
2. **Boot Managers** ([wiki.cachyos.org/installation/boot_managers/](https://wiki.cachyos.org/installation/boot_managers/)):
   - Upstream offers `systemd-boot` (UEFI only), `rEFInd` (UEFI only), `GRUB`
     (BIOS & UEFI, TPM PCR measured boot built-in, broad FS support, note MSI
     UEFI quirk risk), and `Limine` (BIOS & UEFI, FAT/ISO9660 `/boot`, no
     built-in TPM PCR measurement without UKI).
   - Gaslux's signed capability contract (`archiso-cachyos`) currently allows
     only `grub` on `bios/mbr` and `uefi/gpt` with `secureBoot: "unsupported"`.
3. **Secure Boot**:
   - Upstream recommends custom key enrollment (`sbctl`) with `systemd-boot`.
   - Gaslux forbids automatic Secure Boot or firmware-key modification;
     `secure_boot_enabled=True` remains a hard preflight rejection.

## Implemented CachyOS Modules & Contracts

- `assets/live/gaslux_cachyos_archiso_adapter.py` — strict `TypeError`/`ValueError`
  metadata checks, official GPG signing record validator (read-only), upstream
  boot manager matrix enforcing Gaslux's `grub`-only contract.
- `assets/live/gaslux_cachyos_preflight.py` — cleaned `EXE001` lint; preserves
  diagnostic-only `probe_cachyos` / `assess_cachyos_lifecycle`.
- `assets/live/gaslux_cachyos_handoff_auth.py` — Ed25519 detached signature
  verification (via `openssl pkeyutl -rawin`), canonical JSON, `gaslux.*`
  cmdline binding, explicit `uefi/gpt` and `bios/mbr` paths, `O_NOFOLLOW` +
  `O_PATH` FD guard.
- `assets/live/gaslux_cachyos_pacman_policy.py` — strict `SigLevel` token
  validator, HTTPS-only mirror filter, `pacman.conf` generator & `pacman-conf`
  checker, Arch-native target provisioning contract (rejects Debian
  `dpkg`/`apt`/`shim`/`update-grub` hooks), and ALPM version-delta update
  evaluator rejecting fake no-op updates and downgrades.
- `assets/live/gaslux_cachyos_uefi_writeset.py` — protected EFI path guard
  (case-insensitive), NVRAM write denials, sampled ESP snapshot diff, no-follow
  exact-child cleanup preview (`O_PATH`-safe), honest unpinned GRUB identity
  report, and UEFI/GPT + BIOS/MBR uninstall & rollback verification contracts.

## Permanent Restrictions & Remaining Blockers

`approvedMutation=false`; `productionStorageWritesAuthorized=false`;
`sameDiskDualBootVerified=false`; `rollbackProven=false`;
`releaseEligible=false`; `stable=false`.

Remaining operational gates (Issue `#3`):
1. Pin exact official CachyOS ISO release, size, SHA-256, and verified `.sig`
   plus exact `grub` package version/binary/module digests.
2. Execute independent operational A/B proof for CACHY-BCD-682 on authorized
   disposable Windows 10/11 VMs with matched QCOW2/OVMF/TPM checkpoints.
3. Prove full install, autonomous Linux + Windows boot, real `pacman -Syu`
   kernel/GRUB update + reboot, in-place uninstall, and power-cut rollback on
   both SeaBIOS/MBR and OVMF/GPT disposable VMs.
