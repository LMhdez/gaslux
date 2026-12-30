# Pop!_OS / System76 backend — independent experimental workstream

**Status: lab-only diagnostic, not an installer.** This diagnostic module depends only on the shared read-only media tools already integrated into `dev`.

## Grounded policy

System76's published installation guidance requires disabling Secure Boot.
Pop!_OS uses **systemd-boot for UEFI** and **GRUB for legacy BIOS**. Its
installer offers advanced/custom partitioning, while full-disk encryption
on a Windows-shared drive is not a supported assumption.

The probe:
- Distinguishes generic and NVIDIA x86-64 media policy (actual ISO exact
  variant binding awaits verified signed metadata).
- Refuses UEFI/MBR and BIOS/GPT, wrong bootloader, enabled Secure Boot,
  mismatched `os-release ID=pop`, bad ISO hash, or Windows-shared full-disk
  encryption.
- Accepts BIOS/MBR and UEFI/GPT **as upstream candidates**, never claiming
  those combinations are installed or certified in Gaslux.
- Returns `installationAuthorized: false`, regardless of test outcome.

## Remaining implementation

1. Pin exact official ISO variant/bytes/SHA in a maintainer-signed v2
   catalogue. Do not reuse an unrelated Mint/Zorin squashfs even if both
   images contain `casper`.
2. Verify real Pop live root and System76 distinst/pop-installer identity
   from the **same** pinned ISO and authenticate Windows-to-live handoff.
3. Implement native target installation, account/locale, firmware-specific
   boot chain (including kernelstub / systemd-boot UEFI), update resilience
   and Windows boot entry recovery.
4. Exercise install, dual-boot, updates, uninstall and rollback with disposable
   Windows 10 BIOS/MBR, Windows 10 UEFI/GPT, Windows 11 UEFI/GPT guests.
   Never test on physical disks without independent recovery evidence.

Sources:
- https://support.system76.com/support/install-pop
- https://support.system76.com/support/bootloader
- https://support.system76.com/support/windows
- https://github.com/pop-os/iso/blob/master/config/pop-os/24.04.mk

## Isolation from legacy Mint/Zorin installer

The Pop!_OS preflight does **not** authorize System76 target installation or
alter the WPF wizard, release catalogue, schema or disk/EFI writer. The
shared `configure-target-main.sh` refactor from historical PR #20 is
already present in the `dev` workstream, but it remains **Mint/Zorin only**.

The two explicit phases are `configure_common_ubuntu_target` (account,
locale, keyboard, time zone, sharing and optional development settings) and
`configure_legacy_grub_target` (Casper cleanup, initramfs, GRUB, boot-update
guards and first-boot resize). `validate_legacy_target_backend_or_die`
executes before target configuration and accepts only the verified
`mint/linuxmint` or `zorin/zorin` pair under `debian-squashfs`.
It rejects `popos/pop`, `system76`, unknown identities and mismatched
firmware/layout; this installed-target check is **not** a pre-disk Windows
authorization gate.

The existing synthetic tests for `test_ubuntu_target_backend_preflight.py`
retain original Mint/Zorin operation order and rejection behavior; the
candidate media CI also runs `bash -n` on the shared installer shell. These
checks do not execute native `distinst` and do not prove Mint/Zorin reinstall,
Pop!_OS installation, Windows boot or rollback.

The obsolete official-ISO workflow and older exploratory documentation from
PR #20 are not production acceptance gates. Any new System76 writer requires
its own authenticated media/handoff, boot/update policy and disposable
Windows dual-boot and recovery evidence before catalog promotion.

## Verified `distinst` build20 provenance audit (2026-12-25 UTC)

Verdict: **`SOURCE_TO_ELF_UNPROVEN`**. Live read-only checks against official
endpoints established:

- `https://api.pop-os.org/builds/24.04/intel` still serves build `20`
  (`pop-os_24.04_amd64_intel_20.iso`, `2955067392` bytes, SHA-256
  `a0ef3842ab710db4f4407cf3499560b59dddbbcd59bee17beab7b0e99dc22b4c`).
  `SHA256SUMS` matches, and the ISO HTTP `Last-Modified` header is
  `Wed, 01 Oct 2025 22:56:14 GMT`.
- `pop-os/repo-release/build.sh` mirrors `apt.pop-os.org/staging/master` into
  `apt.pop-os.org/release`, keyed by full Git commit SHA. Both pools now retain
  only `282dfc441ee608e963930d0ce01f04b672ca4f71`
  (`distinst_0.3.2~1789591789~24.04~282dfc4_amd64.deb`, committed
  `2026-09-16T20:49:49Z`); earlier commits (`143114f7...`, `e395b7cb...`)
  return HTTP 404. Neither `.buildinfo` nor `.changes` is published in the APT
  pool.
- Non-executing extraction of `./usr/bin/distinst` from live
  `distinst_0.3.2~1789591789~24.04~282dfc4_amd64.deb` (deb SHA-256
  `0283c818b4a0dac21896bdacb0f7ea37a46b26bf66a97491a79d74e43155dee6`) yielded
  ELF SHA-256 `90e575790e7a4152b32f35883fe74a44647e0e5f971ade4f39cc4513611dd57b`
  and GNU Build ID `613748a8a5476391edb783c31ff40983a8589187`, which **does not
  match** the pinned build20 ELF SHA-256
  `8bfedbc2d6921c440449ec1fda8c4e4d1c0078d69db5aa5832d9a7bf8b13e1a5`.
- Timeline correction for PR `#353`: `143114f7fffc4060a7586b940863c3be043d9ab9`
  was authored `2025-09-29T16:12:06Z` but committed `2025-10-02T15:34:44Z` and
  built on Launchpad (`~system76-dev/+archive/ubuntu/pre-stable/+build/31332982`)
  at `2025-10-02T16:37:36Z` — **after** the ISO `Last-Modified` timestamp. The
  immediately preceding `noble` build before `2025-10-01T22:56:14Z` is
  `e395b7cb4d32ab3ca0cb2e9e557bd2ba53973148` (committed `2025-09-25T22:01:26Z`,
  Launchpad build `31318408` built `2025-09-25T22:17:09Z`).
- On Launchpad (`~system76-dev` tracks `~dev` builds, distinct from
  `apt.pop-os.org/release`), `.changes` and `.buildinfo` remain HTTP 200 for
  both `31318408` and `31332982`, while their `.deb` binaries return HTTP 404.
- Git comparison shows `e395b7cb` → `143114f7` is 2 commits ahead
  (`Cargo.lock`, `Cargo.toml`, `src/auto/retain.rs`,
  `src/installer/steps/configure/chroot_conf.rs`); `143114f7` → `282dfc44` is
  12 commits ahead across 12 files, with the 5 install-path files
  (`cli/src/main.rs`, `src/installer/mod.rs`, `initialize.rs`, `partition.rs`,
  `bootloader.rs`) unchanged across those commits. Source stability is **not**
  binary provenance.
- Closing this gate requires extracting `/var/lib/dpkg/status` and
  `/usr/bin/distinst` (SHA-256 + GNU Build ID) from the GPG-verified build20
  ISO **and** obtaining System76's historical signed `apt.pop-os.org/release`
  `.deb` / `InRelease` / `.buildinfo` attestation (or a reproducible build).

## Expanded fail-closed contracts (offline, deny-only)

- `assets/live/gaslux_popos_distinst_adapter.py`:
  - `select_popos_bootloader` strictly checks `str`/`bool` types, enforces
    Secure Boot disabled on both `uefi/gpt` and `bios/mbr`, and separates UEFI
    (`systemd-boot`, `bootctl install --no-variables`, `kernelstub`) from BIOS
    (`grub`, `grub-install`, `update-grub`) with
    `reuses_legacy_debian_shim_hooks=False`.
  - `assess_distinst_prewrite_boundary` enforces `POP-DISTINST-PREWRITE-01`
    rules (rejecting `distinst --test` dry-run assumptions, Windows ESP
    formatting, protected Windows roles, unowned NVRAM mutation, speculative
    MBR/EBR rewrite, wrong pins, or self-asserted `source_to_elf_verified`) and
    only ever emits `DENY_NO_WRITER`.
  - `assess_popos_update_plan` enforces firmware-specific update hooks,
    blocks legacy Debian/shim hook reuse, requires pre-update checkpoint and
    Windows Boot Manager preservation, and always returns
    `updateAuthorized=False`.
  - `assess_popos_uninstall_plan` enforces per-transaction ownership, blocks
    shared/protected Windows deletion and MBR/EBR rewrites, returns reverse
    order stages, and always returns `uninstallExecutionAuthorized=False` and
    `rollbackVerified=False`.
- `auto_tests/tools/gaslux_popos_build20_source_elf.py`:
  - Preserves `inspect_package_status` compatibility with
    `schemas/popos-build20-source-elf-deny.schema.json`.
  - Adds pure-Python `parse_elf64_metadata` (ELF64 x86-64 + GNU Build ID from
    `PT_NOTE`/`SHT_NOTE`), single-FD `sha256_regular_owned_file` /
    `_read_regular_owned_bytes` (no double-open TOCTOU),
    `classify_distinst_elf_provenance`, and `inspect_build20_extraction`.
    Rejects the 2026 `282dfc4` release ELF, post-ISO source commits
    (`282dfc44`, `143114f7`), mismatched/missing Build IDs, and self-attested
    `buildinfo`/APT flags. Always returns `SOURCE_TO_ELF_UNPROVEN`.

## Historical PR audit (2026-12-25 UTC, base `origin/dev@60840735`)

PR `#633` (`e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`) is **merged** in
`origin/dev`. None of the open historical drafts were updated within the last
30 minutes (latest `updatedAt`: `2026-12-24T13:45:27Z`).

| PR | State | Head | Updated (UTC) | Classification | Notes |
| --- | --- | --- | --- | --- | --- |
| `#353` | OPEN (draft) | `0896c444` | `2026-12-24T13:45:27Z` | `HAS_UNIQUE_CHANGES` | Metadata parser partially in `dev` (`#632`); workflow/doc/full-file checks remain in draft; `143114f7` timeline corrected above. |
| `#343` | OPEN (draft) | `1ab4c582` | `2026-12-24T10:03:04Z` | `HAS_UNIQUE_CHANGES` | Core `DENY_NO_WRITER` & `--test` non-readonly boundary ported cleanly here; stacked lab write-set modules stay in draft. |
| `#329` | OPEN (draft) | `61c46bc4` | `2026-11-22T14:20:10Z` | `BLOCKED` | Depends on stacked `#324`/`#298` `SafeWorkspace` & synthetic six-GPT lab not present in `dev`. |
| `#324` | OPEN (draft) | `868a54c3` | `2026-12-24T13:45:26Z` | `HAS_UNIQUE_CHANGES` | Pure EFI comparator (`windows10_popos_efi_boot_gate.py`) already in `dev` (`#632`); FD/snapshot process boundary remains in draft. |
| `#298` | OPEN (draft) | `fa2ffe35` | `2026-11-22T11:39:54Z` | `BLOCKED` | Synthetic six-GPT safety partial awaiting independent Safety audit. |
| `#296` | OPEN (draft) | `abeb45b2` | `2026-11-22T11:12:01Z` | `OBSOLETE_SUPERSEDED` | Earlier F-01–F-04 branch superseded by `#298` on same base `#291`. |
| `#293` | OPEN (draft) | `609f4bf2` | `2026-11-21T18:35:26Z` | `OBSOLETE_SUPERSEDED` | Earlier 2026-11-21 F-01–F-04 attempt superseded by `#296`/`#298`. |
| `#291` | OPEN (draft) | `1f1e3a92` | `2026-11-21T17:57:21Z` | `BLOCKED` | Base synthetic six-GPT lab depending on `#232`; Safety F-01–F-04 findings unresolved. |
