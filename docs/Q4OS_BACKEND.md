# Q4OS — native partitioned installation workstream

**Status: read-only experimental candidate probe, no installer.**
Independent of CachyOS. Stacked only on shared lab-media preflight.

Q4OS 6.10 Andromeda was announced as the updated stable release on
8 October 2026. It is based on Debian 13 Trixie. The native Q4OS live
media uses Calamares. The distinct **Q4OS for Windows** program installs
into a Windows filesystem folder: that is *not* the Gaslux native
partitioned installation model.

## Important identity mismatch

Unlike the existing `osReleaseId=q4os` assumption in the draft signed
catalogue v2 policy, Q4OS 6.9 evidence shows `ID=debian` in
`/etc/os-release`. Q4OS identity requires independently checked
Q4OS-specific version evidence (e.g. `/etc/q4os_version`) **from the
same verified native ISO**, plus a real Calamares installation payload.
This early module refuses missing/malformed version evidence, and
reports that ISO-to-live identity binding is **not yet proven**.

The current probe conservatively rejects Secure Boot enabled until
the exact native image signing chain is independently verified; this
does not claim Q4OS itself lacks Secure Boot support.

## Support boundaries

- BIOS/MBR and UEFI/GPT are candidate modes only; the existing MBR
  4-entry/extended/logical and UEFI ESP preservation requirements apply.
- UEFI/MBR and BIOS/GPT are refused.
- The user must not be sent to Calamares' interactive partitioning; an
  authenticated unattended native backend and transaction-owned target
  provisioning are not implemented.
- No ISO URL, exact bytes or SHA-256 is invented or included in the
  stable distribution catalogue.

## Still blocked

Actual ISO inspection; native Calamares partition intent handoff;
Windows storage transaction; disk ownership evidence; bootloader
and update durability; first Linux and Windows boot; uninstall; power
loss; and WinRE/BCD/MBR/ESP rollback in disposable Windows 10/11 VMs.

Official Q4OS sources:
- https://q4os.org/blog.html
- https://q4os.org/dqa007.html
- https://www.q4os.org/forum/viewtopic.php?pid=35537
- https://www.q4os.org/forum/viewtopic.php?id=6390

## 2026-12-25 update — #558 source authenticity & Calamares contract hardening

- Upstream release shift: Q4OS released **6.11 r2** on 24 December 2026
  (`q4os-6.11-x64.r2.iso`, HTTP `Content-Length: 1847296000`, SourceForge SHA-256
  `b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0`).
  `q4os-6.11-x64.r1.iso` remains available (`1855488000` bytes, SHA-256
  `e29032193ac73f97184e520935ce6af24dbb2cd3bbf813fe25d4c33b89775463`), while
  `q4os-6.10-x64.r2.iso` now returns HTTP 404 on SourceForge `/stable/`.
  No ISO bytes were downloaded or locally hashed in this update.
- Detached GPG signatures: **none published** for Q4OS ISOs as of 2026-12-25
  (`q4os.org/downloads1.html`, SourceForge `/stable/`, and
  `mirror.velden.media/isos/q4os/stable/` publish `md5sum.txt` only; SourceForge
  metadata exposes HTTPS SHA-256). Q4OS forum thread `id=6390` (2026-12-04)
  states ISO signing is still *"a task in progress"*. APT repo keys do not
  authenticate ISOs.
- `assets/live/gaslux_q4os_preflight.py` now provides
  `classify_q4os_source_provenance()` and `PINNED_NATIVE_RELEASES` (#558),
  separating `CRYPTOGRAPHIC_GPG_SIGNED`, `HTTPS_SHA256_CHECKSUM_ONLY`,
  `LEGACY_MD5_ONLY`, `REJECTED_WINSETUP_MEDIA`, and `UNVERIFIED_MEDIA`.
  It never fabricates a key or grants installation/release authority.
- `assets/live/gaslux_q4os_calamares_adapter.py` now includes fail-closed
  contract validators for live handoff, BIOS/MBR & UEFI/GPT target plans
  (including exact sector-size MBR LBA bounds, `installEFIFallback=false`,
  protected Windows ESP/BCD/WinRE paths, and historical hook hazard reporting),
  update persistence, and uninstall/rollback baseline verification.
- Historical PRs audited: `#351` and `#345` code/tests/schemas are already in
  `dev` (hardened v2 via `#628`/`#632`); `#338`/`#318`/`#299`/`#266` retain
  unreviewed QEMU/QMP/boundary layers pending independent Safety review; `#231`
  is obsolete and conflicting.
- All release, boot, install, dual-boot, and rollback gates remain **false**.
