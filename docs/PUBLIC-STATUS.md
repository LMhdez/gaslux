# Public status, downloads and compatibility

This page separates what is published today from code that exists only in
candidates. It describes documentation and release status, not a guarantee that
an installation is safe on a particular physical computer.

Status date: **31 December 2026 (UTC)**.

## Published releases

| Item | Published status |
| --- | --- |
| Stable Gaslux release | None |
| Latest published prerelease | **31 December 2026 GASLUX Alpha, tag `a9d3e9c`** |
| Published asset names | `GASLUX-a9d3e9c-windows-x64.zip`, `gaslux-installer-bios.iso`, `gaslux-installer-uefi.iso` |
| Published development catalogue | [signed `/dev/v2/releases.json`](https://lmhdez.github.io/gaslux/dev/v2/releases.json) and [`/dev/v2/catalog.json`](https://lmhdez.github.io/gaslux/dev/v2/catalog.json); legacy-signed [`/dev/releases.json`](https://lmhdez.github.io/gaslux/dev/releases.json) and catalogue are preserved byte-for-byte |
| Previous published prerelease | **30 December 2026 alpha, tag `d6bc1a8`** with `Libertix-d6bc1a8.zip`, `libertix-installer-bios.iso` and `libertix-installer-uefi.iso`; assets remain available |
| Proposed GASLUX 0.5 metadata | `release-config.json` in `main` proposes `GASLUX 0.5`; **no 0.5 release is published** |

The published `a9d3e9c` alpha uses the GASLUX artifact names `GASLUX.exe`,
`GASLUX-a9d3e9c-windows-x64.zip`, `gaslux-installer-bios.iso` and
`gaslux-installer-uefi.iso`. It is a development prerelease, not a production
certification. The earlier `d6bc1a8` alpha used the inherited Libertix artifact
names and remains downloadable.

The legacy signed manifests and historical Libertix-named assets stay in place
during the catalogue transition. New clients read `/v2/` first and fall back to
the legacy signed catalogue only when the `/v2/` catalogue document returns
HTTP 404. Invalid signatures, hashes or other failures never trigger fallback.
The legacy support files `aria2-64.zip`, `ext4-win-driver.exe`, `grldr` and
`grldr.mbr` remain available from the same channel.

### Direct downloads for GASLUX Alpha `a9d3e9c`

| Artifact | Direct link |
| --- | --- |
| Windows application ZIP (`GASLUX.exe` inside) | [`GASLUX-a9d3e9c-windows-x64.zip`](https://github.com/LMhdez/gaslux/releases/download/a9d3e9c/GASLUX-a9d3e9c-windows-x64.zip) |
| BIOS/MBR installer image | [`gaslux-installer-bios.iso`](https://github.com/LMhdez/gaslux/releases/download/a9d3e9c/gaslux-installer-bios.iso) |
| UEFI/GPT installer image | [`gaslux-installer-uefi.iso`](https://github.com/LMhdez/gaslux/releases/download/a9d3e9c/gaslux-installer-uefi.iso) |
| Release page | [https://github.com/LMhdez/gaslux/releases/tag/a9d3e9c](https://github.com/LMhdez/gaslux/releases/tag/a9d3e9c) |

### Downloading safely

1. Use the [GitHub Releases page](https://github.com/LMhdez/gaslux/releases) or
   the signed development metadata above. Do not treat a README mention or a
   workflow name as a download link.
2. Expect the `a9d3e9c` alpha to use the GASLUX names, while some internal
   compatibility identifiers keep inherited Libertix names. The earlier
   `d6bc1a8` alpha keeps the Libertix artifact names.
3. Verify the downloaded file against the signed metadata before use. Reusing
   local ISO files still requires the signed catalogue; the installer verifies
   the catalogue signature and expected hashes first.
4. Use development prereleases only in disposable test systems.

## Current implementation versus candidates

```mermaid
flowchart LR
    P["Published today: GASLUX Alpha a9d3e9c<br/>GASLUX names, signed v2 catalogue"] --> L["Mint 22.3 / Zorin 18.1 inherited path"]
    C["Proposed in release-config.json<br/>GASLUX 0.5 metadata, no 0.5 release"] --> B["GASLUX-named WPF app and ISO assets"]
    C --> N["Experimental native backends:<br/>Nobara, CachyOS, Pop!_OS, Q4OS, Bazzite"]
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
| **Nobara 44 Desktop** | Listed | Experimental research backend; a disposable-VM laboratory lifecycle passed (run `52895746263`), but there is no certified Windows-to-Nobara installation | Laboratory UEFI/GPT Secure Boot evidence only; no genuine Windows/Nobara dual-boot acceptance and no production support |
| **CachyOS Desktop 261123** | Listed | Experimental native Archiso/pacstrap backend behind fail-closed admission; a disposable-VM laboratory lifecycle passed (run `52895746236`) | BIOS/MBR and UEFI/GPT are engineering targets, not verified Gaslux support; laboratory Secure Boot evidence only, not production support |
| **Pop!_OS 24.04 LTS** | Listed | Experimental native systemd distinst backend behind fail-closed admission | UEFI/GPT engineering target; Secure Boot must not be assumed supported |
| **Q4OS** | Not listed | Experimental native Calamares-guarded UEFI backend behind fail-closed admission | UEFI/GPT engineering target only; not production-certified |
| **Bazzite** | Not listed | Experimental native bootc Btrfs executor behind fail-closed admission; a disposable-VM laboratory Secure Boot lifecycle passed (run `52888984795`) | **UEFI/GPT only**; BIOS/MBR must be rejected before any disk change; laboratory evidence only, not production support |

No stable release exists. The additional native backends and the GASLUX
branded assets are candidate functionality until exact-candidate packaged
verification, Windows/Linux/recovery evidence and independent review complete.
Laboratory VM results listed below are evidence only and do not change public
production support or the stable catalogue. Unsupported configurations remain
fail-closed.

## Secure Boot laboratory status

The multi-distribution Secure Boot work is tracked in PR #763. Laboratory
evidence is separate from production admission, which remains restricted.

| Area | Current evidence | Limit |
| --- | --- | --- |
| **Q4OS lifecycle** | Run `52835745484` artifact `lifecycle-summary.json`: pinned lab OVMF, baseline `6.12.117-1`, signed update to `6.12.123-1`, post-update boot with `SecureBoot=1` and `SetupMode=0`, rollback `PASS` | Lab-only configuration; full host-report verifier still rejects because the trusted host report lacks the owned image chain (`artifactsVerified=false`) |
| **Q4OS OVMF enforcement** | Run `52835745404` artifacts: signed Debian shim/GRUB/kernel boot; tampered kernel has zero boot markers and rejection; Secure Boot disabled control boots; signed update kernel boots with Secure Boot enabled; Bazzite MOK enrollment probe reaches `SecureBoot=1` with a non-empty `MokListRT` | Firmware enforcement proven for the pinned lab configuration, not physical hardware or production admission |
| **Pop!_OS lifecycle** | Run `52835745441` artifact: Secure Boot rejection preserves the target unchanged, install, first boot, signed update `accountsservice`, post-update reboot and rollback `PASS` | Lab-only; no full Windows/recovery evidence |
| **Bazzite lifecycle** | Run `52835745406` artifact `bazzite-bootc-lifecycle-evidence`: verified signed OCI digests A and B, installed bootc deployment booted A, updated to B on next boot, rolled back to A on third boot, and separate owned uninstall preserved the synthetic Windows ESP byte-for-byte | Non-Secure-Boot default lifecycle; `bootmgfw.efi` is synthetic |
| **Bazzite Secure Boot probe** | Dispatch run `52888984795` artifact `bazzite-secure-boot-probe-evidence` (id `18297954141`, digest `0cc32ed2...`): cosign verified both baseline and updated OCI digests; boot 1 digest A (`b22165f1...`), updated boot 2 digest B (`9b9b2b13...`) and rollback boot 3 restored digest A (`1b385943...`); every boot reported `SecureBoot=1`, `SetupMode=0`, kernel `7.2.7-ogc1.1.fc44.x86_64` and the enrolled UBlue `MokListRT`; Windows ESP preserved | Laboratory OVMF configuration with the lab-enrolled official UBlue MOK; no host negative-control enforcement proof, no genuine Windows dual boot, no production admission |
| **CachyOS lifecycle** | Run `52895746236` artifact `cachyos-native-lifecycle-evidence` (id `18301846617`, digest `97f517f4...`): first boot `7.3.7-2-cachyos` with `SecureBoot=1`, `SetupMode=0`; pacman kernel update to `7.3.9-1`; post-update boot `7.3.9-1-cachyos`; rollback PASS; host Windows baseline checks true | Disposable-VM laboratory result only; not production certification or genuine Windows dual-boot acceptance |
| **Nobara** | Run `52895746263` artifact `nobara-live-boot-evidence` (id `18302239159`, digest `32c267f1...`): install and official MOK enrollment of both Nobara CAs; first boot kernel `7.3.8-201.nobara.fc44.x86_64`, `SecureBoot=1`, `SetupMode=0`; DNF GPG-verified kernel upgrade to `7.3.10-200`; post-update boot; EFI rollback and uninstall preserved synthetic Windows `bootmgfw.efi`, BCD, WinRE and NTFS data | Disposable-VM laboratory result with a synthetic Windows ESP; no genuine Windows/Nobara dual boot and no production certification |

Production admission stays fail-closed. A passing laboratory job is not a
product certificate or public production support.

## Related documentation

- [Release, signing and Pages workflow](RELEASES.md)
- [Architecture contract](ARCHITECTURE.md)
- [Backend index](distro-backends/README.md)
- [Brand assets and social preview notes](brand/README.md)
- [Q4OS backend dossier](distro-backends/Q4OS.md)

For repository history and the current review state, check the live GitHub pull
requests and release pages; documentation can lag behind new commits.
