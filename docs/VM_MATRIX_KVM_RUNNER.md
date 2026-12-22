# Gaslux VM Matrix — R2 Media & KVM Runner Setup

This document describes how `.github/workflows/gaslux-vm-matrix.yml` executes disposable QEMU/KVM validation against the private Windows 11 Enterprise LTSC 2024 Evaluation base image stored in Cloudflare R2.

## Current verified baseline

- **Media storage:** Private Cloudflare R2 bucket `gaslux-private-windows-media` (`WEUR`, `Standard`, public `r2.dev` disabled).
- **Artifact:** `windows-base.qcow2.zst` (`4,752,797,767` bytes / ~4.43 GiB, within the 10 GB-month free tier; `$0.00/mo` with zero egress fees).
- **Integrity:** `sha256sum -c -` runs on the downloaded `.qcow2.zst` **before** `zstd -d -T0 --rm`.
- **Disposable overlay:** `qemu-img create -f qcow2 -b "$base_img" -F qcow2 "$overlay_img"`; QEMU also runs with `-snapshot` and a disposable copy of `OVMF_VARS`.
- **Verified runner profiles:**
  - `ubuntu-24.04` (default): `/dev/kvm` is `false`; QEMU falls back to `-accel tcg,thread=multi -cpu max`. Reaches TianoCore OVMF + Windows 11 boot spinner in 120s (`run 51067755192`).
  - `self-hosted-kvm`: targets `[self-hosted, linux, x64, kvm]`. Not yet provisioned or tested in CI.

## Provisioning a KVM-enabled self-hosted runner

1. Use a dedicated, disposable x86_64 Linux host (or VM with nested virtualization) with:
   - Hardware virtualization enabled (`/dev/kvm` present, readable and writable by the runner user).
   - At least 100 GiB free disk space on the runner work directory.
   - `qemu-system-x86`, `qemu-utils`, `ovmf`, `zstd`, `curl`, `awscli` preinstalled (note: the workflow currently uses `sudo apt-get` to ensure packages are present).
2. Verify KVM access as the runner user:
   ```bash
   ls -l /dev/kvm && test -r /dev/kvm && test -w /dev/kvm && echo "KVM_READY"
   ```
3. Register the GitHub Actions runner with the exact labels:
   ```text
   self-hosted,linux,x64,kvm
   ```
4. Dispatch the workflow from `main` only:
   ```bash
   gh workflow run gaslux-vm-matrix.yml --ref main \
     -f distro=q4os \
     -f firmware=uefi-gpt \
     -f boot_probe_seconds=180 \
     -f runner_profile=self-hosted-kvm
   ```

## Security & safety rules

- **Never** expose a self-hosted KVM runner to untrusted `pull_request` triggers. Keep `gaslux-vm-matrix.yml` strictly `workflow_dispatch` on `refs/heads/main`.
- **Never** pass `/dev/*` physical block devices into `auto_tests/tools/gaslux_vm_boot_harness.py`. The harness rejects `/dev/*` and non-regular overlay files unconditionally.
- Keep `boot_verified: false`, `physical_disk_touched: false`, and `release_eligible: false` until actual guest desktop login, Linux dual-boot, update/reboot, uninstall, and rollback evidence are captured and audited per `AGENTS.md`.
- Keep all R2 credentials and `GASLUX_PRIVATE_WIN_MEDIA_SHA256` inside the `main`-restricted GitHub Environment `gaslux-private-windows-media`.
