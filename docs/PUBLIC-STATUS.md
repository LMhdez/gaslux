# Public status, downloads and compatibility

This page separates what is published today from code that exists only in
candidates. It describes documentation and release status, not a guarantee that
an installation is safe on a particular physical computer.

Status date: **30 December 2026 (UTC)**.

## Published releases

| Item | Published status |
| --- | --- |
| Stable Gaslux release | None |
| Latest published prerelease | **30 December 2026 alpha, tag `d6bc1a8`** |
| Published asset names | `Libertix-d6bc1a8.zip`, `libertix-installer-bios.iso`, `libertix-installer-uefi.iso` |
| Published development catalogue | [signed `/dev/releases.json`](https://lmhdez.github.io/gaslux/dev/releases.json) and its legacy-signed catalogue |
| Proposed GASLUX 0.5 metadata | `release-config.json` in `main` proposes `GASLUX 0.5`; **no 0.5 release is published** |

The published alpha uses the inherited Libertix artifact names. The proposed
GASLUX candidate names are `GASLUX.exe`,
`GASLUX-<version>-windows-x64.zip`, `gaslux-installer-bios.iso` and
`gaslux-installer-uefi.iso`. They become downloadable only after an authorized
release publication from the release workflow.

The legacy signed manifests and historical Libertix-named assets stay in place
during the catalogue transition. New clients read `/v2/` first and fall back to
the legacy signed catalogue only when the `/v2/` catalogue document returns
HTTP 404. Invalid signatures, hashes or other failures never trigger fallback.
The legacy support files `aria2-64.zip`, `ext4-win-driver.exe`, `grldr` and
`grldr.mbr` remain available from the same channel.

### Downloading safely

1. Use the [GitHub Releases page](https://github.com/LMhdez/gaslux/releases) or
   the signed development metadata above. Do not treat a README mention or a
   workflow name as a download link.
2. Expect the published alpha to use the Libertix names and embedded Libertix
   identifiers. A GASLUX-named executable is a candidate until an authorized
   release publishes it.
3. Verify the downloaded file against the signed metadata before use. Reusing
   local ISO files still requires the signed catalogue; the installer verifies
   the catalogue signature and expected hashes first.
4. Use development prereleases only in disposable test systems.

## Current implementation versus candidates

```mermaid
flowchart LR
    P["Published today: alpha d6bc1a8<br/>Libertix names, legacy signed catalogue"] --> L["Mint 22.3 / Zorin 18.1 inherited path"]
    C["Candidate in main<br/>GASLUX 0.5 metadata, unreleased"] --> B["GASLUX-named WPF app and ISO assets"]
    C --> N["Experimental native backends:<br/>CachyOS, Pop!_OS, Q4OS, Bazzite"]
    B --> G["Fail-closed packaged admission<br/>and release review still required"]
    N --> G
```

The proposed `release-config.json` contains five catalogue entries: Linux Mint
22.3 Cinnamon, Zorin OS 18.1 Core, Nobara 44 Desktop, CachyOS Desktop 261123 and
Pop!_OS 24.04 LTS. A catalogue entry identifies install media and expected
hashes; it is not evidence that a backend is production-certified.

| Distribution | Published alpha catalogue | Candidate implementation in `main` | Firmware / Secure Boot position |
| --- | --- | --- | --- |
| **Linux Mint 22.3 Cinnamon** | Listed | Inherited Debian/Ubuntu-family backend | Existing BIOS/MBR and UEFI/GPT paths subject to preflight; no blanket certification |
| **Zorin OS 18.1 Core** | Listed | Inherited Debian/Ubuntu-family backend | Existing BIOS/MBR and UEFI/GPT paths subject to preflight; no blanket certification |
| **Nobara 44 Desktop** | Listed | Research/backend work only | Live boot evidence is **not** installed-system acceptance |
| **CachyOS Desktop 261123** | Listed | Experimental native Archiso/pacstrap backend behind fail-closed admission | BIOS/MBR and UEFI/GPT are engineering targets, not verified Gaslux support |
| **Pop!_OS 24.04 LTS** | Listed | Experimental native systemd distinst backend behind fail-closed admission | UEFI/GPT engineering target; Secure Boot must not be assumed supported |
| **Q4OS** | Not listed | Experimental native Calamares-guarded UEFI backend behind fail-closed admission | UEFI/GPT engineering target only; not production-certified |
| **Bazzite** | Not listed | Experimental native bootc Btrfs executor behind fail-closed admission | **UEFI/GPT only**; BIOS/MBR must be rejected before any disk change |

No stable release exists. The four additional native backends and the GASLUX
branded assets are candidate functionality until exact-candidate packaged
verification, Windows/Linux/recovery evidence and independent review complete.

## Secure Boot laboratory status

The multi-distribution Secure Boot work is tracked in PR #763. Laboratory
evidence is separate from production admission, which remains restricted.

| Area | Current evidence | Limit |
| --- | --- | --- |
| **Q4OS lifecycle** | Run `52835745484` artifact `lifecycle-summary.json`: pinned lab OVMF, baseline `6.12.117-1`, signed update to `6.12.123-1`, post-update boot with `SecureBoot=1` and `SetupMode=0`, rollback `PASS` | Lab-only configuration; full host-report verifier still rejects because the trusted host report lacks the owned image chain (`artifactsVerified=false`) |
| **Q4OS OVMF enforcement** | Run `52835745404` artifacts: signed Debian shim/GRUB/kernel boot; tampered kernel has zero boot markers and rejection; Secure Boot disabled control boots; signed update kernel boots with Secure Boot enabled; Bazzite MOK enrollment probe reaches `SecureBoot=1` with a non-empty `MokListRT` | Firmware enforcement proven for the pinned lab configuration, not physical hardware or production admission |
| **Pop!_OS lifecycle** | Run `52835745441` artifact: Secure Boot rejection preserves the target unchanged, install, first boot, signed update `accountsservice`, post-update reboot and rollback `PASS` | Lab-only; no full Windows/recovery evidence |
| **Bazzite lifecycle** | Run `52835745406` artifact `bazzite-bootc-lifecycle-evidence`: verified signed OCI digests A and B, installed bootc deployment booted A, updated to B on next boot, rolled back to A on third boot, and separate owned uninstall preserved the synthetic Windows ESP byte-for-byte | Non-Secure-Boot default lifecycle; `bootmgfw.efi` is synthetic |
| **Bazzite Secure Boot probe** | Run `52846069366` artifact `bazzite-secure-boot-probe-evidence`: vendored cosign key verified the official Universal Blue image; installed bootc deployment boot 1 reported `SecureBoot=1`, `SetupMode=0` and a non-empty `MokListRT`; boot 2 after `bootc upgrade` kept Secure Boot enabled and changed boot ID | `bootc upgrade` reported `No update available` for the same signed digest, and the probe has no rollback step. A digest-changing signed update and rollback under Secure Boot remain unproven. The separate default lifecycle run `52835745406` showed A->B->A rollback only with Secure Boot outside the test |
| **CachyOS lifecycle** | Run `52835745428` artifact failed in phase 2. Installation passed and signed `grubx64.efi` started, but GRUB reported `verification requested but nobody cares` for its modules and kernel, then `you need to load the kernel first` and `Failed to boot both default and fallback entries`; the serial log stayed at the GRUB menu until the 240-second login timeout | First installed boot under Secure Boot did not reach the OS. The GRUB module/kernel verification configuration must be fixed before installed Secure Boot lifecycle acceptance |
| **Nobara** | Live-only boot research | Not installed-system acceptance; do not count as dual-boot or Secure Boot evidence |

Production admission stays fail-closed. A passing lab job is not a product
certificate.

## Related documentation

- [Release, signing and Pages workflow](RELEASES.md)
- [Architecture contract](ARCHITECTURE.md)
- [Backend index](distro-backends/README.md)
- [Brand assets and social preview notes](brand/README.md)
- [Q4OS backend dossier](distro-backends/Q4OS.md)

For repository history and the current review state, check the live GitHub pull
requests and release pages; documentation can lag behind new commits.
