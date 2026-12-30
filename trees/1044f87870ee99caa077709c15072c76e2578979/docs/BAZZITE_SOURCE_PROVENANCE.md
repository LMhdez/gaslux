# Bazzite 2026: Atomic OCI trust vs installable ISO trust

This branch adds a read-only check for official Bazzite Atomic OCI metadata.
It is **not** an ISO download, install, boot, or a valid proof that the new
live installer supports unattended native partitioned Windows coexistence.

The upstream public key copied into `assets/keys/bazzite-upstream-cosign.pub`
is from:
https://github.com/ublue-os/bazzite/blob/main/cosign.pub

It verifies the official `ghcr.io/ublue-os/bazzite:stable` signature using
Cosign, then independently checks its GitHub provenance attestation via
`gh attestation verify --repo ublue-os/bazzite`. Both must succeed.
The `stable` tag is intentionally mutable, so CI must report the **resolved
digest** for any candidate; no release metadata may pin the tag alone.

The upstream Bazzite installer documentation says its new installer lacks
manual partitioning; dedicated Windows dual-boot has additional restrictions.
The older ISO is a **separate source format** and must not be conflated with
new-installer bootc media or its OCI image digest.

The Linux target must eventually verify independent EFI ownership, Btrfs and
Atomic deployment identity, rollback and kernel updates. No Windows/BCD/ESP/
WinRE disk writes are performed by the OCI provenance verification.

Upstream references:
- https://github.com/ublue-os/bazzite/blob/main/cosign.pub
- https://docs.bazzite.gg/General/Installation_Guide/install-guide/
- https://docs.bazzite.gg/General/Installation_Guide/legacy-install/
- https://universal-blue.discourse.group/t/bazzites-biggest-update-deck-44-has-launched-happy-birthday-to-universal-blue/12373

## Live upstream provenance snapshot (2026-12-25, read-only)

- `assets/keys/bazzite-upstream-cosign.pub` matched `ublue-os/bazzite/cosign.pub`
  byte-for-byte via GitHub API.
  SHA-256: `af78ecfda6eb21c35195af3739341715e9cfc3f2f5911dd9c10b0670547bf6e8`.
  Also identical to `assets/live/bazzite_cosign_20261120.pub` from draft PR #262.
- `ublue-os/bazzite/.github/workflows/build_iso.yml` (blob
  `141b7c6b7e36dd8121e37043da7c1c37d1cefc36`) builds
  `${image_name}-${tag}-live-amd64.iso`, computes `${ISO_NAME}-CHECKSUM`, signs
  with `cosign sign-blob` (Cosign v2.6.5) to `${iso}.sig`, generates GitHub
  build provenance attestation (`actions/attest-build-provenance@v4`), and
  uploads to Cloudflare R2.
- `HEAD https://download.bazzite.gg/bazzite-stable-live-amd64.iso.sig` returned
  HTTP 200 (`content-length: 96`, `last-modified: Thu, 17 Dec 2026 20:59:43 GMT`).
  Availability of `.sig` does not substitute for downloading, externally
  pinning, and cryptographically verifying the exact release ISO bytes.
- Upstream releases observed: Bazzite `45.20261221` (published
  `2026-12-21T09:56:44Z`); `bootc-dev/bootc` `v1.17.7` (published
  `2026-12-21T14:49:56Z`). Pinned `bootc` `v1.17.1` annotated tag object
  `434e0e7e1b2631c65babd0eee4c456fd77fa9070` resolves to commit
  `d01e723ae9480fa53aa9db09a7eff0439548e9f6` (`verification.reason: unknown_key`).
- `bootc-dev/bootc` commit `fb3813dc138cf1273763760755fdf3cb61647785`
  (`2026-12-05T01:45:56Z`) is `"ci: Attest build provenance of the release archives"`.
- Upstream `docs.bazzite.gg/General/Installation_Guide/manual_partitioning/`
  (Dec 2026) documents manual partitioning on the new live ISO installer, but
  explicitly warns that the installer places the bootloader on the **first EFI
  system partition** on the drive (leaving a second ESP empty) and shares the
  existing Windows ESP. This remains incompatible with Gaslux's unverified
  shared-ESP write boundary until an exact write-set and recovery proof exist.
- Upstream `bootc.dev` documentation states that `bootc` invokes `bootupctl
  backend install` for GRUB+shim and does **not** automatically run
  `bootupctl update` after installation; on the `composefs` backend,
  `bootc edit`, `bootc install reset`, and `bootc-boot-complete.service` are
  not yet implemented and only the first ESP found is used.
- No ISO bytes were fabricated, and no real installation, dual-boot, update,
  uninstall, or recovery proof is claimed here.
