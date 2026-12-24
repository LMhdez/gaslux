# Gaslux VM Matrix — R2 Media & KVM Runner Setup

This document describes how `.github/workflows/gaslux-vm-matrix.yml` executes disposable QEMU/KVM validation against the private Windows 11 Enterprise LTSC 2024 Evaluation base image stored in Cloudflare R2.

## Current verified baseline ($0.00/month)

- **Media storage:** Private Cloudflare R2 bucket `gaslux-private-windows-media` (`WEUR`, `Standard`, public `r2.dev` disabled).
- **Artifact:** `windows-base.qcow2.zst` (`4,752,797,767` bytes / ~4.43 GiB, within the 10 GB-month free tier; `$0.00/mo` with zero egress fees).
- **Integrity:** `sha256sum -c -` runs on the downloaded `.qcow2.zst` **before** `zstd -d -T0 --rm`.
- **Disposable overlay:** `qemu-img create -f qcow2 -b "$base_img" -F qcow2 "$overlay_img"`; QEMU also runs with `-snapshot` and a disposable copy of `OVMF_VARS`.
- **Verified runner profiles:**
  - `ubuntu-24.04` (default, public repo, **4 vCPUs / 16 GiB RAM**): **`/dev/kvm` IS available** on the hosted runner as `crw-rw---- 1 root kvm`. Installing `qemu-system-x86` can trigger udev rules that reset `/dev/kvm` permissions to `0660`, so `.github/workflows/gaslux-vm-matrix.yml` applies `sudo chmod 666 /dev/kvm || true` in the probe step and immediately before launching `auto_tests/tools/gaslux_vm_boot_harness.py`. The harness then auto-selects **`-accel kvm -cpu host`** with up to 4 vCPUs and 8192 MB RAM.
  - `self-hosted-kvm` (optional): targets `[self-hosted, linux, x64, kvm]` for private forks or workloads needing more than 4 vCPUs / 16 GiB RAM. Not required for the current baseline; not yet provisioned or tested in CI.

## Verified live run progression

| Run | Mode / Flags | Elapsed | Result |
| :--- | :--- | :--- | :--- |
| `51062017822` | R2 `r2-s3` + `zstd -d` + 80 GiB overlay only | 2m27s | `media_verified_overlay_ready` (vs. Tailscale Pi download cancelled at 120m) |
| `51065006900` | TCG `-cpu qemu64` (2 vCPU, 4 GiB, `90s`) | 9.0s in QEMU | Early reset after `BdsDxe: starting Boot0001` (`qemu64` lacks Windows 11 24H2 features) |
| `51067755192` | TCG `-cpu max` (2 vCPU, 4 GiB, `120s`) | 120.37s in QEMU | 6 screenshots (`1280×800`); TianoCore + Windows 11 boot spinner |
| `51069735838` | TCG `-cpu max` (2 vCPU, 4 GiB, `600s`) | 600.28s in QEMU | 30 screenshots (`1280×800`); cleared TianoCore logo, still on Windows 11 spinner |
| `51073791250` | Probe found `/dev/kvm` (`crw-rw---- 1 root kvm`), 4 vCPU / 8 GiB, `180s` | 180.27s in QEMU | `kvm_ok=true` in probe, but fell back to `tcg` because `apt-get install qemu-system-x86` reset `/dev/kvm` to `0660` |
| **`51075732267`** | **Real KVM (`-accel kvm -cpu host`, 4 vCPU, 8 GiB, `120s`)** | **120.51s in QEMU (5m54s total)** | **`qemu_accel: "kvm"`, `qemu_cpu_model: "host"`, 6 screenshots; reached Windows 11 `Getting ready` setup screen** |

> **Honest verification limit (per `AGENTS.md`):** Reaching `Getting ready` under real KVM proves Windows 11 24H2 boot progression on a disposable 80 GiB QCOW2 overlay. It does **not** prove OOBE/desktop completion, Linux dual-boot, package/kernel update persistence, uninstall, rollback, or physical-disk safety. All receipts keep `boot_verified: false`, `physical_disk_touched: false`, and `release_eligible: false`.

## Reproducing the hosted KVM boot probe

```bash
gh workflow run gaslux-vm-matrix.yml -R LMhdez/gaslux --ref main \
  -f distro=q4os \
  -f firmware=uefi-gpt \
  -f boot_probe_seconds=120 \
  -f runner_profile=ubuntu-24.04
```

## Optional: Provisioning a self-hosted KVM runner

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

## Windows lifecycle instrumentation for #611

The separate gaslux-agent-lifecycle-research workflow uses trusted main code.
[Run 51427079675](https://github.com/LMhdez/gaslux/actions/runs/51427079675)
at 8f851dc9 stopped in base_windows_boot after 300.26 seconds. Artifact
17703931487 contains 690 serial bytes ending at Windows Boot Manager.
No readiness or integrity markers arrived. Windows service startup is unknown.

For UEFI/GPT the workflow now uses virt-customize offline on the disposable
overlay before QEMU starts. The Windows firstboot service launches the trusted
PowerShell collector as SYSTEM. It registers a startup task for return boots
before measuring the baseline. The read-only seed alone cannot launch the script.
A customisation failure stops the job before boot. Check the workflow step log
in that case. No private base image or overlay should be uploaded.

Look for GASLUX_COLLECTOR_START=baseline or =return and, on failure,
GASLUX_COLLECTOR_ERROR with the phase and stage in the COM1 log.
Neither diagnostic proves readiness. Each Windows phase needs its own
completion marker, four unambiguous digests and successful ACPI shutdown.
Both sets of hashes must match. Real Windows and full lifecycle validation
remain pending until the trusted workflow exercises the change.

### Collector failure at the BCD read

[Run 51433839722](https://github.com/LMhdez/gaslux/actions/runs/51433839722)
on 1875715c reached baseline/bcd in 72.1 seconds. Artifact 17705077526
confirms collector startup. The old error marker omits the exception, so
the cause of that read failure remains unknown.

The collector in d830f92 selects the unique system ESP and uses a read-only
stream compatible with shared writers for the BCD and boot manager. It
resolves the recovery partition from the unique reagentc device path and
reads winre.wim through the same temporary drive-letter mechanism. Only
the baseline can create the canary. An exclusively locked BCD still fails.
An exported store cannot prove byte equality of the live hive.

Inspect GASLUX_COLLECTOR_DETAIL for the field, exception, HRESULT and message.
Typical Windows HRESULTs include 0x80070020 for sharing violations,
0x80070005 for access denied and 0x80070002 or 0x80070003 for missing files
or paths. GASLUX_COLLECTOR_READ is diagnostic only. Any failure suppresses
all integrity and readiness markers.

Run `python3 -m unittest auto_tests.tests.test_windows_integrity_collector`
with pwsh on a POSIX host for file-level checks. These tests stand in for
Windows device discovery and COM1. A real Windows baseline and return are
still required to validate the mounted partitions and active hive.

### Separate guest and offline checks for #611

[Run 51438063001](https://github.com/LMhdez/gaslux/actions/runs/51438063001)
recorded a sharing violation (0x80070020) on the live BCD. Artifact
17706323253 showed no matching recovery path and successful ESP and DATA
reads. It did not capture enough information to determine WinRE status.

The guest now reports ESP, WinRE and DATA plus the phase completion marker.
The runner waits for a QEMU-observed guest-requested shutdown event and QEMU exit before opening the persistent
QCOW2 overlay read-only with libguestfs. This follows the post-boot disk
inspection in windows_cachyos_postext4_windows.py at c26db284.
The unique ESP must match the guest boot manager hash. Only the original
EFI/Microsoft/Boot/BCD hive supplies the fourth digest. A serial BCD value
is ignored. See guest_boot_verified, guest_shutdown_event_verified,
offline_bcd_sha256 and offline_error on the two Windows phase records.
Both boots, both offline measurements and matching hashes remain mandatory.
The QMP event records a guest shutdown request; by itself it does not prove
filesystem sync/unmount or transaction durability.

When REAgentC reports disabled recovery without a location, only the
disposable first boot may enable it. Check GASLUX_WINRE_STATE for the staged
image or recovery partition search. The collector opens index 1 with DISM,
queries REAgentC again after activation, records GASLUX_WINRE_LOCATION and
hashes the registered WIM. Missing, ambiguous or invalid sources fail.
Return cannot repair WinRE. Its location and digest must match baseline.
No private image, BCD export or WIM belongs in the artifact.

### Windows shutdown before offline inspection

[Run 51443957123](https://github.com/LMhdez/gaslux/actions/runs/51443957123)
reached GASLUX_WIN_READY. Artifact 17710494280 then shows Windows Boot
Manager starting again. The 90-second wait expired despite an eventual
QEMU exit code of zero. No offline BCD measurement was accepted.

The disposable first boot and return task opt into -ShutdownAfterCollection.
After successful collection Windows emits its phase completion marker and
GASLUX_SHUTDOWN_REQUEST, then invokes `shutdown.exe /s /t 0` without force.
This is a shutdown request; the collector does not inspect or change the
effective Fast Startup/hybrid mode. Microsoft documents `/hybrid` as an option
in the [shutdown command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/shutdown),
but the runner's QMP event and QEMU exit do not establish which shutdown mode
the guest actually used.
The runner subscribes to QMP before waiting for the collector. Each Windows
phase must record a SHUTDOWN event with guest=true and reason=guest-shutdown,
followed by QEMU exit zero within the same 90-second budget. Inspect
qmp_shutdown_event, qmp_error and guest_shutdown_event_verified in the
receipt.
A reset, host termination, missing request or collector error prevents
offline inspection. Process cleanup cannot satisfy this check. This event and
process exit do not alone prove filesystem sync/unmount, guest integrity, or
durability of a completed lifecycle operation. Unit and mocked QMP tests do
not prove a real Windows image's effective shutdown mode, sync/unmount, or
durability. These remain unverified pending genuine Windows lifecycle
evidence. Eventual #611 acceptance requires real Windows evidence of the
effective shutdown mode; `/s`, the QMP event, and mocked tests alone cannot
satisfy that gate.

### Linux phase guest shutdown event

Lifecycle phases that report Linux markers now receive a QMP ACPI
`system_powerdown` request and must emit a QEMU-observed guest-requested `SHUTDOWN` event
(`guest=true`, `reason=guest-shutdown`) followed by QEMU exit code zero before
the phase can be verified or the next phase can run. The runner does not send
QMP `quit` to certify completion; timeout, rejected shutdown, reset, suspend,
hibernate, wake, or abnormal exit leaves the phase unverified. QMP command
replies are matched by request ID;
interleaved events are queued rather than treated as command responses, and a
rejected command remains a failure even if a shutdown event arrives. The
receipt records `guest_shutdown_event_verified` and `qmp_shutdown_event` for
executed guest phases. This evidence establishes
guest-requested QEMU shutdown and normal emulator exit only; it is not proof of
filesystem sync/unmount or persistence. Focused tests exercise mocked
QMP/process boundaries; they do not establish genuine Windows or full Nobara
lifecycle acceptance. These checks supplement, and do not narrow, #611's
consolidated acceptance gates.
