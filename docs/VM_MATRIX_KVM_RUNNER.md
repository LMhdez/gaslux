# Gaslux VM Matrix — R2 Media & KVM Runner Setup

This document describes how `.github/workflows/gaslux-vm-matrix.yml` executes disposable QEMU/KVM validation against the private Windows 11 Enterprise LTSC 2024 Evaluation base image stored in Cloudflare R2.

## Lifecycle platform identity limitation (2026-12-25 10:01 UTC)

A direct read of the lifecycle artifacts from
[run 51454444033](https://github.com/LMhdez/gaslux/actions/runs/51454444033)
and [run 51656318600](https://github.com/LMhdez/gaslux/actions/runs/51656318600)
found that the artifacts labelled Windows 11 and Windows 10 respectively have
byte-identical 950-byte baseline serial logs, SHA-256
`63eab9f8b61a7931f8afefff4ed9153faf88cbef971acdaab653daa579f1904d`.
Their ESP, WinRE and DATA baseline hashes also match; their BCD hashes differ.
Both 3,831-byte Mint handoff logs match SHA-256
`b28d442bef74bd0778385bfb0a1ecc2708bb07e1ed3bdcfa757919fd0328558e`.
The downloaded logs were hashed and matched their respective receipts.

Both runs used trusted main
`e4095d4bcc4238fe0c82618256757f93ed21447c`, not #619. Its lifecycle
workflow uses the same configured private-media secret names for every
platform; the platform label selects firmware and the overlay name, not a
separately authenticated Windows version. The baseline serial logs and
receipts do not establish Windows edition, version or build. Identical
observations do not prove that the private image or secret values were
identical across runs, but the labels alone cannot prove distinct Windows 10
and Windows 11 coverage. Each claimed platform requires authenticated media
identity and independently verified guest OS identity bound to the run.
This is in addition to the missing product transaction binding and consistent
overlay/OVMF checkpoint; it does not authorize guest writes or Linux handoff.

### Candidate Windows identity cross-check (2026-12-25 UTC)

The local candidate based on #619
`a3ccb96f7f06e9b4b40a93bfdbba97492db4c950` requires the requested platform,
owned backing-chain witness and coordinated collector outside dry-run. After
each Windows phase's clean QMP shutdown and chain revalidation, the runner
compares the phase/run-bound guest-reported client build and edition against
the stopped overlay's read-only Windows SOFTWARE and SYSTEM registry hives.
It rejects non-client ProductType, disagreement, missing or ambiguous phase
evidence, and builds inconsistent with the requested platform (Windows 10
19041–21999, Windows 11 22000 or newer). Return and post-uninstall must also
match the baseline build and edition. The platform selects a Windows family,
not a specific edition; the reported edition is compared, not pre-authorized.

The registry is a second observation of guest-controlled state, **not an
authenticated independent identity**. Guest compromise, unauthenticated
backing provenance and same-UID races remain outside this check. Collector
preparation and baseline work can occur before the post-shutdown comparison.
The receipt explicitly records `windows_identity_authenticated=false`;
`trusted_transaction_binding_unavailable` and the existing checkpoint and
release gates remain closed. These changes have not been tested with a real
Windows guest, libguestfs registry hive or protected workflow.
On the Windows development host, the lifecycle, guest-seed, Windows collector
and VM-matrix workflow unittest selection ran 82 tests: 69 passed and 13
skipped; three POSIX-only cases were excluded. The new offline registry tests
mock libguestfs, and the collector test mocks Windows identity APIs. The
existing dispatch-only `owned_qcow2_contracts` job now selects the new Python
tests, but has not run on this candidate.
Full-file Ruff reported 146 findings; a line-based diff check found none
starting on changed lines. This is not a clean full-file lint result.

#### Python binding and invocation review (2026-12-25 10:25 UTC)

Static inspection of the upstream libguestfs v1.52.2 source at
[`4fab007be2bdd0622f992b9799b597fee0b6df5d`](https://github.com/libguestfs/libguestfs/commit/4fab007be2bdd0622f992b9799b597fee0b6df5d)
found [`hivex_value_type` returns `RInt64`, `hivex_value_value` returns
`RBufferOut`, and `hivex_value_string` returns `RString`](https://github.com/libguestfs/libguestfs/blob/4fab007be2bdd0622f992b9799b597fee0b6df5d/generator/actions_hivex.ml);
the [Python generator](https://github.com/libguestfs/libguestfs/blob/4fab007be2bdd0622f992b9799b597fee0b6df5d/generator/python.ml)
converts `RInt64` to a Python integer and `RBufferOut` to bytes. This agrees
with the candidate's type checks. That source also specifies `RInt64` handles
for `hivex_root`, `hivex_node_get_child` and `hivex_node_get_value`; the
mocked test now uses integer handles and rejects malformed DWORD buffers. This
is source evidence, not execution against the runner's installed package or a
real hive.

The only tracked non-test invocation of `run_lifecycle` is the protected
workflow's CLI call, which passes `--platform "$PLATFORM"` from the matrix,
the owned backing path and collector coordination. Other workflow imports use
helper functions rather than invoking the lifecycle; dry-run remains exempt
from these runtime arguments. A workflow-contract assertion now checks the
platform argument. Local Windows has no libguestfs/QEMU tools; the only WSL
distribution is stopped Docker Desktop, and its Docker daemon is unavailable.
The existing Actions job checks out its dispatched SHA, so the unpublished
candidate cannot be exercised there without publishing it. No Linux/libguestfs
integration or hive test was run, and no workflow, host block device or secret
was used.
The targeted Windows unittest selection (six identity/phase/workflow cases
and `test_gaslux_vm_matrix_workflow`) passed all 14 tests. These use mocked
libguestfs and do not close the real-hive validation gap.

#### Exact-head Linux offline result (2026-12-25 10:30 UTC)

[Run 51770555824](https://github.com/LMhdez/gaslux/actions/runs/51770555824)
was dispatched at #619 head
[`daa5e794eb171206ead8e93458a4d10cccb84f8f`](https://github.com/LMhdez/gaslux/commit/daa5e794eb171206ead8e93458a4d10cccb84f8f).
The [`owned_qcow2_contracts` job](https://github.com/LMhdez/gaslux/actions/runs/51770555824/job/160046672042)
passed **23 tests, zero skips**, including real `qemu-img` synthetic image
contracts and Linux Unix-socket peer checks. `plan_matrix` and `vm_preflight`
were skipped. The new Windows identity and offline registry tests used mocks;
there was no guest boot, real libguestfs hive, Windows media, lifecycle or
checkpoint evidence.

The existing secret-free hosted job could in principle install the relevant
libguestfs packages and test Hivex against an owned, workspace-confined
regular-file image. That would exercise a libguestfs appliance, not a Windows
boot. A suitable pinned, verified hive fixture and isolation/resource checks
would still be required. The public upstream Hivex `minimal` fixture is
[documented as derived from a Windows 2003 hive](https://github.com/libguestfs/hivex/blob/d971aebb0f6ffb29d21e4d789df2d0d878f6ecca/images/README),
so it must not be described as a wholly synthetic hive. No CI change or
real-hive test was performed. The local host has no available Linux/libguestfs
runtime. The real-API and real-hive integration gap therefore remains open;
no gate changed.

## QMP process identity follow-up (2026-12-25 09:20 UTC)

On the local child of [#619 head `96a707f98b17828e8aa49a1614c1480014115183`](https://github.com/LMhdez/gaslux/pull/619),
all three lifecycle QMP consumers require Linux `SO_PEERCRED` to match the
live child QEMU PID and host UID before the QMP handshake. Missing credentials,
another process or UID, and an exited child fail closed. This is a local
process/monitor association, not proof of QEMU executable provenance, image
ownership, SSH/VNC endpoint identity, guest identity, or transaction binding.
It does not protect against a malicious process with the same UID.

On Windows Python, the four offline mocked QMP identity and shutdown tests
passed: `python -m unittest
auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_monitor_requires_launched_qemu_peer_before_qmp_handshake
auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_monitor_fails_closed_without_peer_credentials
auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_qmp_requires_guest_shutdown_and_normal_exit
auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_confirm_guest_shutdown_handles_reset_and_forced_exit`.
No Linux peer-credential integration, QEMU, private media or guest was run.
The [prior Linux run 51738856075](https://github.com/LMhdez/gaslux/actions/runs/51738856075)
tested the parent, not this change. SSH/VNC binding and a consistent overlay
plus OVMF checkpoint before `reboot-ready` remain missing; the unconditional
`trusted_transaction_binding_unavailable` handoff gate remains closed.
No reboot-ready acknowledgement or lifecycle completion is authorized by this
change. Mint/Zorin production paths and release gates are unchanged.

At [commit `720742cd`](https://github.com/LMhdez/gaslux/commit/720742cd628fa7d3748cd6afe019d5b5315f98da),
the follow-up added a Linux-only Unix-socket subprocess test in the isolated
`qmp_peer_contract` job. It checks the kernel-reported
PID and UID for the real socket server and rejects a different live process.
It also rejects the real peer UID against a mocked different expected UID;
it does not run a process under a different UID or require privileges. The
job was restricted to the follow-up branch and launched no guest or
private-media job. [Run 51762734194](https://github.com/LMhdez/gaslux/actions/runs/51762734194)
passed four tests without skips on that commit. None of these checks
authenticates the guest or closes the transaction and checkpoint gaps.

On 2026-12-25 09:28 UTC, the candidate replaced that branch-specific job
with its three QMP tests in the existing `owned_qcow2_contracts` job. This
job still runs only on dispatch of the #619 branch, with private-media and
VM jobs excluded on that ref. The combined job has not run on this candidate;
it can be validated after a permitted fast-forward of #619. The earlier run
does not validate the combined job or the candidate commit.

### Combined offline result (2026-12-25 09:32 UTC)

[#619](https://github.com/LMhdez/gaslux/pull/619) was fast-forwarded to
`f69038b57703637c8f03b9ad433cd8b42697867c`. On that exact SHA,
[run 51763303287](https://github.com/LMhdez/gaslux/actions/runs/51763303287/job/160023334829)
passed all 19 `owned_qcow2_contracts` tests with no skips, including real
Unix-socket peer PID/UID checks and synthetic `qemu-img` chain contracts.
`plan_matrix` and `vm_preflight` were skipped; no guest, private media or
lifecycle ran. The mismatched expected UID was mocked, not a different-UID
process. The [PR evidence comment](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8062349561)
records the result.

The local QMP peer check does not authenticate the guest, image, SSH/VNC
endpoint or transaction. Trusted transaction binding and a consistent
overlay/OVMF checkpoint before `reboot-ready` remain missing; the Linux
handoff gate stays closed. This result is not proof of installation,
Windows return, rollback, or release readiness.

### Two-phase transaction binding and stopped-state checkpoint (2026-12-25 UTC)

Two fail-closed contracts were added to `fix/611-lifecycle-complete`:

- `gaslux_vm_guest_seed.require_transaction_binding` binds the `baseline` and
  comparison guest storage snapshots to one run, one Windows selector and one
  identical `transactionObservation` (`recoveryRunId`, `transactionSha256`,
  `planSha256`, `ledgerSha256`, `baselineSha256`). `verify_windows_geometry`
  accepts a binding only when it recomputes from the same snapshots; anything
  else returns `trusted_transaction_binding_unavailable` or
  `trusted_transaction_binding_mismatch`.
- `gaslux_vm_lifecycle_runner.capture_owned_state_checkpoint` hashes the
  stopped guest's overlay and disposable OVMF vars as one cut, with absolute
  paths, `O_NOFOLLOW`, single-link regular files, same-UID ownership on POSIX and
  a before/after inode and timestamp comparison. The runner captures the cut
  after the Windows guest exits and revalidates it after the offline BCD audit;
  `verify_owned_state_checkpoint` rejects any change. The receipt records
  `checkpoint_verified`, `transaction_binding_verified` and the digests.

The `owned_qcow2_contracts` job now includes
`test_owned_state_checkpoint_binds_overlay_and_ovmf_cut`.

Limits: the checkpoint is local, same-UID TOCTOU remains, the product still
runs no host controller and no real SSH/VNC binding exists. No guest, Windows
media or protected run was executed, so no lifecycle, checkpoint or binding
claim is made; `full_lifecycle_verified` stays false and
`trusted_transaction_binding_unavailable` still blocks Linux handoff.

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
The runner waits for clean ACPI shutdown before opening the persistent
QCOW2 overlay read-only with libguestfs. This follows the post-boot disk
inspection in windows_cachyos_postext4_windows.py at c26db284.
The unique ESP must match the guest boot manager hash. Only the original
EFI/Microsoft/Boot/BCD hive supplies the fourth digest. A serial BCD value
is ignored. See guest_boot_verified, clean_shutdown_verified,
offline_bcd_sha256 and offline_error on the two Windows phase records.
Both boots, both offline measurements and matching hashes remain mandatory.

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
GASLUX_SHUTDOWN_REQUEST, then invokes shutdown.exe /s /t 0 without force.
The runner subscribes to QMP before waiting for the collector. Each Windows
phase must record a SHUTDOWN event with guest=true and reason=guest-shutdown,
followed by QEMU exit zero within the same 90-second budget. Inspect
qmp_shutdown_event, qmp_error and clean_shutdown_verified in the receipt.
A reset, host termination, missing request or collector error prevents
offline inspection. Process cleanup cannot satisfy this check.

### #619 Windows lifecycle audit (2026-12-24 UTC)

At [head 5145f2eb](https://github.com/LMhdez/gaslux/pull/619/commits/5145f2eb18bff86314e82b96d710b592e945de80),
the post-uninstall path confirmed QMP shutdown but did not check the
phase-specific shutdown request or late collector errors before offline BCD
inspection. The follow-up applies the same checks to all three Windows boots.
This is an offline guard, not guest-boot evidence.

Outstanding blockers include the startup task scheduling `return` rather than
`post_uninstall`, unconditional GPT/ESP assumptions for BIOS, exact baseline
geometry comparison during the installed return, optional installation ledger
validation, and firmware-only best-effort rollback being insufficient to prove
uninstall. These paths need independently validated repairs and real disposable
guest evidence. The exact-head [research run](https://github.com/LMhdez/gaslux/actions/runs/51466654284)
skipped its full-installed-lifecycle job; it does not prove Windows installation,
dual boot, update, uninstall, or recovery.

[Reconciliation #620](https://github.com/LMhdez/gaslux/issues/620), rechecked
2026-12-24 UTC, remains open. Relative to main
`e4095d4bcc4238fe0c82618256757f93ed21447c`, #619 has two exclusive commits:
`44b84297b6aa0b5cf71b991008cfc29d3e50c359` changes Linux shutdown handling
in the lifecycle runner, and `5145f2eb18bff86314e82b96d710b592e945de80`
changes that runner, the guest seed, their two test files, and the lifecycle
workflow. Neither commit is an ancestor of observed dev
`86a1e0174b6176a94a429fec200a10e2f1a99de3`; all five paths are absent there.
This limited follow-up is not an equivalence or supersession assessment.
Preserve #619, its branch and its separate evidence, including the
[unpublished candidate report](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8036396470).

### A6 phase-mismatch follow-up (2026-12-24 17:14 UTC)

A6 found that parent `ad20e1abf514373c86fac397b0513bbc70566ecb` awaited
`GASLUX_WINDOWS_UNINSTALL_OK` and `GASLUX_SHUTDOWN_REQUEST=post_uninstall`,
while the persistent startup task always invoked `-Phase return`; therefore
the post-uninstall wait could not complete using that task. The preceding
historical blocker is not a claim about this follow-up.

The local child schedules `return` with a flag to replace its own startup
task with `post_uninstall` after successful return collection, before its
success marker. It retains run ID and shutdown arguments and fails return
collection if replacement fails. Source blob
`008a9df785ff640d2b98b207d319896c230fba4e` and test blob
`4a4cae02357e7d1a47911b4f7b6b87bb6b243482` were tested in this child.
The PowerShell test executes the generated collector with stubbed device,
task-registration and shutdown boundaries: on the parent it failed because
the return action lacked the transition flag; on the child it passed for
all three actions and rejected registration and integrity failures. It does
not demonstrate Windows Task Scheduler behavior, an actual shutdown, or a VM.

On Windows, the broader three-suite unittest command ran 45 tests with one
failure (POSIX `/dev` path expectation), two errors (missing `sh`), and ten
skips. The local scheduler test and workflow contract passed. At observation,
the existing lifecycle workflow was `disabled_manually`; its credentialed
job checks out main, dispatch requires main, and the private environment
allows main only. Running it could not test this unpushed child. No bypass or
VM was attempted. [Exact-head run 51466654284](https://github.com/LMhdez/gaslux/actions/runs/51466654284)
skipped the full installed lifecycle and has no artifacts. The remaining
geometry, BIOS, ledger, rollback and guest-evidence blockers still apply;
this child is not merge-eligible or acceptance evidence.

### Firmware and ledger follow-up (2026-12-24 18:18 UTC)

At parent `3aeb85c82bf5e46cdfa58e990dff6784b6bd03cc`, the lifecycle runner
accepted BIOS/MBR, but Windows evidence and offline BCD selection require a
GPT ESP, while the interactive Linux handoff explicitly sets UEFI and uses
`efibootmgr`. The Windows path normally fails before handoff without the
required evidence; it was not an explicit BIOS admission guard. The child
rejects BIOS/MBR before any runner output or QEMU launch, including dry runs.
This only restricts this experimental harness, not the existing production
BIOS/MBR adapter. UEFI/GPT remains unproven, not newly accepted.

Non-mutating probes also found that the geometry comparator rejects an
ordinary Windows shrink/new Linux partition because it requires the complete
partition list to be byte-identical; identical nonempty geometry strings alone
are accepted without independently validating their meaning. The optional
handoff ledger is silently bypassed when absent and the parser accepts a
fabricated `completed`/`completed` record with a missing run ID and arbitrary
nonempty step list. Conversely, it rejects the canonical state contract's
`succeeded`/`complete` terminal values. These ledger and phase-aware geometry
defects remain unresolved; none of those observations establishes actual
installation or recovery.

With source blob `0027a1ae3d99228fd8e2a566cafdec43ffd82822` and test blob
`fea8cb39f7cfea503cf85af7bd43bc37a0280836`, the BIOS regression failed
against the parent (both non-dry setup and dry run) and passed against the
child with QEMU process creation mocked. UEFI dry-run and Bazzite BIOS
rejection tests also passed. No guest, CI, or private media was used. Full
transaction ownership, Windows return, actual uninstall, rollback, and
interruption/recovery remain unverified; this is not merge or release approval.

### Geometry producer trace (2026-12-24 19:25 UTC)

The local audit reopened firmware candidate
`1f0bf70ad37d06e3ee3b02921407e1c2f9937fa6`; #619 remained open at
[`5145f2eb`](https://github.com/LMhdez/gaslux/pull/619/commits/5145f2eb18bff86314e82b96d710b592e945de80),
and dev was `86a1e0174b6176a94a429fec200a10e2f1a99de3`. This trace
corrects the omission of the product storage inventory from the earlier
local geometry investigation: a producer does exist, but this lifecycle
harness does not establish or consume its evidence.

* `InstallationEngine.Uefi.cs` creates a recovery session and calls
  `InitializeInstallationContextAsync` before storage preparation.
  `InstallationPlanFactory.cs` builds and validates the plan from preflight;
  `InstallationEngine.Plan.cs` writes it, invokes
  `libertix-save-storage-baseline.ps1`, and creates the execution ledger.
* `Scripts/modules/Libertix.StorageBaseline.psm1` writes
  `storage-before-installation.json` with the plan ID, disk identities,
  complete readable partition inventories and source-volume identifiers.
  It validates the affected Windows and optional allocation disks against
  the plan and verifies the baseline before publishing. Its existing
  uninstall check compares protected partition identities and attributes,
  detects unexpected partitions, and has a separate restored-layout mode.
  Its installed-layout source-size check allows a bounded range, rather
  than specifying an exact final shrink. The baseline alone is not proof
  of an owned Linux partition or complete rollback.
* The staging transaction in `Scripts/uefi/Libertix.Uefi.Transaction.ps1`
  records recovery ID, source identity and staging partition GUID/extent.
  The plan supplies final offset and size; online staging and the live
  offline resize enforce their own geometry. For offline resize,
  `assets/live/libertix-uefi-adapter.sh` removes the staging partition and
  creates a new final GPT partition. The saved staging GUID therefore
  cannot simply be assumed to identify that final partition.

The lifecycle workflow's Windows firstboot runs only the integrity collector
and schedules its return task; it does not drive the Windows installer that
creates these product artifacts. The interactive Linux handoff launches the
live installer directly. No host-side acquisition or validation of a plan,
storage baseline and UEFI transaction for that run is present. The optional
serial ledger is neither bound to those artifacts nor validated according to
the canonical state schema. The collector reports only the OS disk's
partition number/offset/size/type; it omits partition GUIDs, attributes,
source-volume identity and any separate allocation disk. No observed
producer-generated transaction, final owned-partition identity, or
phase-specific complete disk snapshot is available to this comparator.

Consequently, a safe typed comparison cannot be completed by manufacturing
fixtures or authorizing a shrink from serial markers. It requires a real
product Windows preparation and a trusted, transaction-bound acquisition
of the validated plan, baseline, ledger and ownership records, plus
complete independently checked observations of both affected disks at
return and after rollback. Final partition identity must account for the
offline relocation path; restored geometry alone cannot prove filesystem,
firmware or ledger recovery. No comparator or production code was changed.
The comparator **does not fail closed**: on this candidate, the read-only
probe with `GASLUX_DISK_ID=x` and `GASLUX_PART_GEOMETRY=garbage` in both
inputs returned `(True, [])`.

`Invoke-Pester -Path '.\PowerShell.Tests\StorageBaseline.Tests.ps1'`
passed 19/19 with Pester 5.7.1 using mocked disk, partition, volume and
NTFS-serial queries. `python -m unittest
auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry`
passed one existing illustrative fixture; it does not cover malformed
identical input. These are unit checks, not a lifecycle or guest run. No
physical disk, private media, guest, CI, push or merge was used. Full
Windows installation, exact installed shrink, uninstall and recovery
remain unverified.

### Observation bridge and explicit deny (2026-12-24 UTC)

The local child of `ffde1a2dfbf187cfd225489f39774176187c022f` adds a
Windows collector snapshot of all enumerated disks and partitions, including
stable disk identity, partition GUID/type/attributes and the Windows
partition selector. Collection failure suppresses the phase success marker.
When the fixed UEFI transaction file exists, the collector checks its
recovery-root and plan/ledger/baseline IDs and reports their SHA-256 digests
and recovery ID. It does not emit the raw artifacts or secrets. These guest
observations and digests are **not trusted authorization**.

The host parser requires one bounded, typed snapshot with matching harness
run ID and phase, valid and unambiguous disk/partition identities and a
unique Windows selector. Return and post-uninstall snapshots also require
the transaction observation. A successfully removed transaction file will
therefore leave post-uninstall unverified until a trusted archive bridge is
implemented. It rejects legacy or incomplete snapshots. Both
geometry comparisons now explicitly return
`trusted_transaction_binding_unavailable` even when those observations
parse successfully. Thus no full-lifecycle or post-uninstall success can be
claimed from this candidate. This is a deny guard, not a completed
plan-bound geometry comparator.

The remaining bridge must actually run the product Windows preparation,
acquire and validate its plan, ledger, protected baseline and transaction
through a trusted host-side boundary, bind their identities to the observed
disks, and establish final owned-partition identity after offline relocation.
Guest-provided IDs or matching digests cannot substitute for that boundary.
The installed shrink, protected extents and restored layout then need
phase-specific comparisons against those independently established inputs;
firmware-only cleanup is not uninstall proof. The actual plan and ledger
remain unavailable to this harness, so this change deliberately does not
fabricate them or accept a hypothetical plan. The snapshot also does not
capture the source NTFS volume serial or volume ID that the product baseline
checks; the Windows drive-letter selector is an observation, not ownership.

The focused Windows-host `python -m unittest` run for
`test_windows_integrity_collector.CollectorSchedulingTests`,
`test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry`
and `test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_bios_lifecycle_rejected_before_outputs_or_qemu`,
plus the guest marker parser and runner dry-run, readiness and post-uninstall
shutdown tests passed nine tests with device/task boundaries mocked. The
exact command was:

```text
python -m unittest auto_tests.tests.test_windows_integrity_collector.CollectorSchedulingTests auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_parse_kv_markers_rejects_echo_conflict_and_replay auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_bios_lifecycle_rejected_before_outputs_or_qemu auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_dry_run_builds_all_six_phases_and_stays_unverified auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_windows_readiness_requires_exact_marker_and_unambiguous_guest_hashes auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_post_uninstall_bcd_requires_shutdown_request_after_clean_exit
```

They exercise the generated PowerShell, typed observations, artifact-ID mismatch and deny
behavior, not a real Windows guest. Before the deny change the existing
geometry test failed because matching legacy markers were accepted. No
guest, physical disk, private media, CI, push or publication was used.

### Host-side producer and image binding trace (2026-12-24 19:48 UTC)

This is a source-only trace of local candidate
`694686eb9a2f4a26db08b88861e52e36a7bee1bc`. The locally cached main and dev
refs were `e4095d4bcc4238fe0c82618256757f93ed21447c` and
`86a1e0174b6176a94a429fec200a10e2f1a99de3`; they were **not** refreshed for
this trace. The candidate is not an ancestor of that cached main.

The lifecycle job checks out trusted main, not this candidate. Its offline
`virt-customize` step installs only the Windows integrity collector and
registers it for first boot. That collector gathers the baseline, schedules
return and shuts down; it does not launch the Windows product installer.
`gaslux_vm_lifecycle_runner.py` then launches a Linux live handoff directly.
Its phase list contains no Windows installation/preparation phase. A plan or
transaction incidentally present on the base image is not evidence that
the current product installation produced it.

The actual UEFI producer is `InstallationEngine.Uefi.cs`:
`CreateUefiRecoverySession` generates a new 32-hex recovery/plan ID and
`InitializeInstallationContextAsync` writes the validated plan, invokes
`libertix-save-storage-baseline.ps1`, and creates the matching ledger before
the storage adapter runs. The baseline records target disk and partition
inventory and NTFS source-volume identity. The UEFI transaction separately
records allocation source and staging ownership. The live context loader
searches the live medium or the product staging volume and validates a
unique plan/state pair, but the workflow seed contains only collectors and
the seed manifest. The lifecycle runner does not acquire or independently
validate the product's recovery-root artifacts. Its optional ledger arrives
over guest serial and is neither mandatory nor a provenance boundary.

The workflow verifies the downloaded Windows media against its configured
SHA-256, then decompresses it if applicable and creates a QCOW2 overlay
using that file as backing. In the compressed case the verified digest is
for the compressed download, not a separately measured digest of the
decompressed backing file. The lifecycle runner is passed the overlay path,
Linux ISO hash and workflow run ID, but not a verified backing-image digest
or an independently validated backing-chain identity. Its receipt and
`run-binding.json` likewise do not bind the product plan/ledger or an
allocation-disk snapshot to that backing image. The product recovery ID is
not the workflow's `GITHUB_RUN_ID-GITHUB_RUN_ATTEMPT`. The existing offline
libguestfs path reads the ESP and BCD after shutdown; it is not an artifact
acquisition or producer-authentication path.

Accordingly there is no authentic, current-run product artifact available to
wire into a host comparator here. Offline reading alone would establish disk
contents, not who produced them or when; selecting a unique recovery folder
or trusting guest marker digests would not prove the missing binding.
Closing this requires a product/runtime integration change: drive the real
Windows preparation, establish a host-controlled checkpoint and trustworthy
transaction-to-run/backing-image binding before accepting its artifacts,
verify the actual backing chain and allocation disk, and preserve the
transaction/ownership evidence across the live transition and rollback.
The offline-resize path recreates the final partition, so its final ownership
cannot be inferred from the staging GUID. These requirements do not grant
permission to add another writer or weaken the product's recovery guards.

No host handoff or synthetic plan was implemented. The explicit geometry deny
in the candidate remains in force. No GitHub API calls, workflow dispatch,
guest run, private-media access, physical-disk operation, push or publication
was performed in this trace.

### Unattended ACK and current evidence (2026-12-24 20:18 UTC)

At this observation [#619](https://github.com/LMhdez/gaslux/pull/619) was
open at `2a5d280d854ebcb6be61e810f189c9dd90795483`. The earlier local
observation/deny candidate is included in that head; no assumption is made
about who published it. A6 independently assessed its deny path as
fail-closed, but the mocked tests and guest-origin digests do not establish
collector provenance or complete installation.

The existing unattended protocol is a coordination mechanism, not a
host-authoritative producer binding. `Helpers/UnattendedWorkflow.cs`
publishes a guest status containing schema version, sequence, stage and time,
then accepts an integer in the guest `.ack` file greater than or equal to
that sequence. `auto_tests/app/services/automation_wizard.py` reads the
status and uploads the ACK over its Windows SSH session after a capture.
Neither document identifies the host-owned QCOW2/backing digest or proves
the emitting product process. A guest-writable status or a host's ACK of it
does not independently authenticate plan contents.

The `installation-started` wait in `InstallationEngine.cs` is before
`StartInstallationAsync` and therefore before UEFI's recovery session,
plan, protected inventory and ledger are created. The next installation
checkpoint is `reboot-ready`, after Windows preparation. There is no
existing unattended checkpoint between production of those artifacts and
the storage adapter. Reusing an earlier ACK would assert artifacts that do
not yet exist; waiting for the later one cannot establish a pre-mutation
baseline. A safe bridge needs an actual product/runtime pre-mutation
checkpoint, host-controlled image and run identity, trusted acquisition and
validation of the producer artifacts, and an independent ownership record
for the final partition. No current host runner supplies those guarantees.
The deny guard therefore remains, and no new host binding was implemented.

[Run 51656318600](https://github.com/LMhdez/gaslux/actions/runs/51656318600)
was **in progress** on trusted main
`e4095d4bcc4238fe0c82618256757f93ed21447c`: the
[Mint UEFI lifecycle job](https://github.com/LMhdez/gaslux/actions/runs/51656318600/job/159674504124)
had verified the Windows media and created its overlay, but its lifecycle
step was still running. Seven available artifacts were research/capacity
artifacts; no full-lifecycle artifact or final result was available at this
observation. This is not evidence of installation or dual boot.

At the same observation [#261](https://github.com/LMhdez/gaslux/pull/261)
was open at `af5d273ed78150614b55269672432fb9523c9a4c`: eight check runs
succeeded, including
[Windows WPF build](https://github.com/LMhdez/gaslux/actions/runs/51659083168/job/159683596824)
and [NTFS static safety](https://github.com/LMhdez/gaslux/actions/runs/51659083172/job/159683596858);
`observer-qemu-required` was skipped. These are not lifecycle guest proof.
The isolated agent context reported repository pull but not push permission;
this was not a repository-wide or technical restriction. No workflow, guest,
disk mutation, merge or publication was performed during that agent trace.

### Lifecycle run 51656318600 final result (2026-12-24 20:31 UTC)

The run completed **failure** in
[the required lifecycle receipt gate](https://github.com/LMhdez/gaslux/actions/runs/51656318600/job/159674504124).
It was `GASLUX-LIFECYCLE - autonomous multi-distro read-only research`,
dispatched on trusted `main` at `e4095d4bcc4238fe0c82618256757f93ed21447c`,
not on the #619 candidate. `run-binding.json` records
`run_kind=dispatch_only`, `candidate_head=null`, and the trusted main SHA.

The receipt records a verified Windows baseline boot and clean shutdown, then
the Mint ISO handoff timed out after 300.11 seconds without
`GASLUX_INSTALL_OK`. Its serial log shows the official pinned ISO at the UEFI
GRUB menu, including `error: can't find command 'grub_platform'`. The installed
Linux boot, Windows return, update/reboot and rollback phases were skipped
because the handoff was unverified. Final BCD, ESP, Windows data and WinRE
integrity are all unverified; `full_lifecycle_verified=false`,
`release_eligible=false`, and `physical_disk_touched=false`. This run proves
neither installation nor the #619 candidate.

### #619 lifecycle failure comparison and bounded handoff correction (2026-12-25 UTC)

Direct inspection of [run 51454444033](https://github.com/LMhdez/gaslux/actions/runs/51454444033)
and [run 51656318600](https://github.com/LMhdez/gaslux/actions/runs/51656318600)
shows the same immediate Mint UEFI handoff failure on Windows 11 and Windows 10,
respectively. Both are `dispatch_only` runs of trusted `main`
`e4095d4bcc4238fe0c82618256757f93ed21447c`, with `candidate_head=null`;
neither exercised the #619 PR code. Each receipt verifies the pinned Mint ISO
SHA-256 `a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4`
and records a successful Windows baseline boot/clean shutdown. The ISO was
present and hash-verified, so these results do not support a claim that media
was missing.

In both runs the `linux_install_handoff` phase waited 300.11 seconds and did
not observe `GASLUX_INSTALL_OK`. The 3,831-byte handoff serial logs have the
same SHA-256 (`b28d442bef74bd0778385bfb0a1ecc2708bb07e1ed3bdcfa757919fd0328558e`):
OVMF starts the UEFI DVD, GRUB prints
`error: can't find command 'grub_platform'`, then remains at the Linux Mint
GRUB 2.12 menu. The receipt classifies this as `markers_missing_timeout`;
the later installed-Linux, Windows-return, update/reboot and rollback phases
are skipped, and all Windows integrity checks remain false. This is the
specific cause of `full_lifecycle_verified=false` in these two receipts.

The #619 candidate now wires the existing deterministic EFI bootstrap into
the trusted workflow for UEFI Mint/Zorin: after ISO size and SHA-256 checks it
builds a separate GRUB EFI disk from the pinned kernel/initrd paths, attaches
that disk for the install-handoff phase only, and leaves the verified ISO
read-only. Its QEMU boot indices select that bootstrap before the ISO and
Windows overlay. Focused tests require the workflow to install the helper
tools and pass the bootstrap disk; this is a candidate correction, not yet a
guest-run result. A new real boot would still need to show the subsequent login
and installer marker before any lifecycle phase could pass.

Geometry remains deliberately fail-closed. The candidate verifier rejects
even a well-formed guest-reported storage snapshot with
`trusted_transaction_binding_unavailable`; guest-reported transaction digests
are observations, not host authorization. No authenticated host-side binding
from the actual Windows preparation plan/ledger and exact disposable image to
the guest geometry is available in these runs. The focused regression test
keeps that denial in place; it does not promote geometry or lifecycle
acceptance. The workflow's `full_lifecycle_verified` gate remains unchanged.

The bounded change is published on #619 at
[`f0b45e3d64708297421736700360512f8a94cf7b`](https://github.com/LMhdez/gaslux/commit/f0b45e3d64708297421736700360512f8a94cf7b).
On that exact tree, five focused geometry/bootstrap tests passed with:

```text
python -m unittest auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_live_efi_disk_guardrail_and_no_bootindex_mixing auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_lifecycle_workflow_p0_contracts auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_lifecycle_workflow_p0_contracts_extended auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_geometry_denies_guest_snapshot_without_host_transaction_binding auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry -v
```

`py_compile` for the two VM tools and two tests, YAML parsing, Git Bash
`bash -n` for the lifecycle run step, and `git diff --check` also passed.
[Actions run 51713039218](https://github.com/LMhdez/gaslux/actions/runs/51713039218)
on the exact SHA completed with `adversarial_contracts` success; its other
jobs were skipped, and it did not execute the VM workflow contract or a guest
boot. No protected-main dispatch or merge was attempted.

### #619 exact-candidate guest probe boundary (2026-12-25 UTC)

The protected `full-installed-lifecycle` workflow on main
`e4095d4bcc4238fe0c82618256757f93ed21447c` permits dispatch only on main and
always checks out main for the credentialed job. A qualifying bot PR can
contribute head metadata, but the job still runs trusted main code. Neither
route can exercise `f0b45e3d64708297421736700360512f8a94cf7b` in the
private-media job. The existing VM-matrix workflow also requires main.

The existing lifecycle workflow therefore has a separately selected,
secret-free candidate probe on the #619 branch. It checks out that exact SHA
without persisted checkout credentials, verifies the pinned public Mint ISO,
uses a fresh regular-file blank QCOW2 without a backing file, and exercises
the candidate EFI helper and QEMU handoff with guest networking disabled.
It uploads only the command, serial, stderr and bounded receipt, not the ISO,
blank disk or firmware variables. This cannot prove a Windows boot, install,
update, rollback, or `full_lifecycle_verified`; the private-media and geometry
gates are unchanged. Its job is dispatch-only and never uses an environment
or secrets. Results must be reported from an actual run, not inferred here.

The first isolated [probe 51713812368](https://github.com/LMhdez/gaslux/actions/runs/51713812368)
checked out exact candidate `f0b45e3d64708297421736700360512f8a94cf7b`,
verified the pinned ISO and the fresh 64 MiB unbacked QCOW2, and launched
the candidate QEMU command with guest networking disabled. QEMU exited 1
before guest boot: `-device ide-hd,drive=liveefi,bus=ide.3,bootindex=1:
Block node is read-only`. The [artifact](https://github.com/LMhdez/gaslux/actions/runs/51713812368/artifacts/17819349509)
contains the command, error and receipt; serial is empty and the blank disk's
before/after SHA-256 matches. No Windows image, installation or lifecycle
acceptance was involved. All non-probe jobs were skipped and the workflow
was restored to `disabled_manually`.

A follow-up uses QEMU's disposable `snapshot=on` writable top layer for the
IDE EFI disk, as already used for the seed disk. The owned source EFI image
remains protected; there has been no guest rerun after that correction, and it
is not evidence that the kernel or login was reached. The unchanged lifecycle
geometry gate still denies without trusted host transaction binding.

On 2026-12-25 UTC, review identified that `snapshot=on` alone does not bind
the writable temporary overlay to the owned workspace. For example, upstream
[QEMU 8.2.2 `create_tmp_file`](https://github.com/qemu/qemu/blob/v8.2.2/block.c)
uses GLib's temporary directory and substitutes `/var/tmp` for the default
`/tmp`; the actual hosted runner's destination must be measured, not inferred
from this source. The candidate lifecycle workflow now creates its private
work directory under `GITHUB_WORKSPACE`, validates the directory and overlay
identity, sets `TMPDIR` to an owned mode-0700 child, checks the EFI source hash
after QEMU, and verifies cleanup of that exact workspace. The secret-free
candidate probe also sets this `TMPDIR` and records QEMU's live `vl.*` file
descriptors and EFI source hashes; it fails if the snapshot location is not
observed inside the owned directory or the source changes. The workflow
cleanup checks that the owned guest directory is gone. These guards are
candidate code and have not yet been demonstrated in the credentialed job.

#### Exact snapshot-fix probe result (2026-12-25 03:17 UTC)

The single requested rerun,
[51714971866](https://github.com/LMhdez/gaslux/actions/runs/51714971866)
([artifact](https://github.com/LMhdez/gaslux/actions/runs/51714971866/artifacts/17821057664)),
ran workflow head `e308ba771a28031536f0fed0f7f894d918c85195` and checked out
candidate `9fe3e6c6213bb67ddd35be8a06c4730fc39df378` without persisted
credentials. The pinned Mint ISO hash was verified; QEMU used TCG/q35,
`-nic none` and a fresh unbacked 64 MiB QCOW2. The real Mint live kernel
`6.14.0-37-generic` and `linux login:` appeared on serial after 130.32 seconds.
The host then terminated QEMU; this is a live handoff probe, not installation.

The receipt shows an open QEMU snapshot descriptor at
`.gaslux-619-efi-probe/qemu-tmp/vl.8RGL03 (deleted)`, inside the explicitly
controlled `TMPDIR`; `snapshot_location_verified=true`. The EFI source hash
before and after was
`845d496f625a14c027f421940761da9855592e82e2ab8f1c2eea67fcc8fec48b`,
and the blank disk hash remained
`1b7af784841125887e688254229e282829e17245d0e47fe7280da9b68a30d9e1`.
The workflow cleanup step verified removal of the owned probe workspace.
All other jobs, including the credentialed lifecycle, were skipped; the
workflow was restored to `disabled_manually`. This confirms snapshot placement
and source preservation only for this isolated hosted-runner attempt, not the
unexecuted protected workflow. No Windows media, install, return, update,
uninstall, rollback or full lifecycle was exercised. The geometry gate still
fails closed without trusted host transaction/image binding.

#### Protected runner confinement follow-up (2026-12-25 03:23 UTC)

Inspection of #619 at `e0f4acbf52d48e9fab407eb7f6aa8c209d98b11f`
confirms that its protected shell exports the owned `TMPDIR` before invoking
`python3 -I`; isolated mode does not remove that OS environment variable.
The runner's QEMU subprocesses previously inherited it, but its
`TemporaryDirectory` relied on Python's default-directory selection. Also,
the original long QMP paths would exceed Linux's 107-byte pathname limit in
a typical hosted workspace: with run ID `51714971866`, the baseline and
post-uninstall paths would be 123 and 133 bytes. The live-only probe did not
exercise those lifecycle QMP paths.

The follow-up requires the live-EFI snapshot directory to be an absolute,
non-symlink, mode-0700 owned sibling of the disposable overlay and EFI image;
otherwise it refuses before producing evidence or starting QEMU. The runner
passes that directory explicitly to `TemporaryDirectory` and in each lifecycle
QEMU subprocess environment. Short QMP names reduce those example paths to 90
bytes; both a protected-step preflight and the QEMU command builder reject
overlong paths. This preserves the existing source-hash and workspace cleanup
guards, and does not change the geometry gate.

On Windows, six focused unittest cases for confinement, the QMP byte limit,
dry-run phases, EFI command construction, workflow isolation and the geometry
gate passed; the intercepted subprocess test did not launch QEMU. YAML parse,
protected-step `bash -n`, Python AST parsing and `git diff --check` passed.
The broader runner unittest command had one unrelated existing Windows failure:
its `/dev/...` path test assumes POSIX path semantics; its QEMU test was skipped
because QEMU was unavailable. POSIX ownership/mode enforcement and the
protected lifecycle itself have not been executed in this follow-up. No new
guest run, installation, Windows return, update, uninstall or rollback is
claimed, and the protected workflow remains unvalidated at runtime.

#### Host transaction provenance reassessment (2026-12-25 03:31 UTC)

At #619 head
[`c1c14919db54578b03af7989b34ade757d7cb248`](https://github.com/LMhdez/gaslux/commit/c1c14919db54578b03af7989b34ade757d7cb248),
the proposed typed host-side plan/ledger-to-geometry binding remains blocked:
the protected job checks out `main`, injects only its Windows integrity
collector, and directly starts the live installer. It does **not** drive the
Windows product preparation that creates a new plan, storage baseline and
ledger. The current collector's matching transaction IDs and hashes are
guest-origin observations, not proof of producer, run or image provenance.
The host `run-binding.json` does not contain those artifacts, and the
read-only libguestfs operation independently checks only ESP/BCD. The workflow
does not pass the runner a verified backing-chain identity. An offline read
alone could establish bytes on an image, not which process produced them.

The actual UEFI producer creates a fresh 32-hex recovery/plan ID and runs
`InitializeInstallationContextAsync` before starting the storage adapter.
The existing unattended `installation-started` acknowledgement precedes
creation of these artifacts; `reboot-ready` follows preparation. Neither is
an authenticated pre-mutation capture boundary. Moreover, the host lifecycle
run ID is a separate Actions run/attempt string. The plan/ledger therefore
cannot be bound by equating it with the guest recovery ID, and the final
partition GUID cannot be inferred from the staging GUID after offline
relocation.

A non-mutating in-memory comparison also exposed a separate ledger mismatch:
the canonical live validator accepts a synthetic schema-valid ledger with
`status=succeeded`, `phase=complete` and the complete ordered step list, while
`parse_transaction_ledger` rejects it. Conversely, that parser accepts a
synthetic `completed`/`completed` ledger with a guest-asserted
`recoveryRunId` that the canonical validator rejects. The schema contains no
`recoveryRunId` property. The existing parser test passes against that
noncanonical fixture; this is **not** producer evidence or a safe basis for
binding. This mismatch and the optional serial-ledger path remain unresolved.

Four existing focused unittest cases passed: typed snapshot parsing followed
by the explicit deny, malformed geometry, replay/conflicting markers, and
the current ledger-parser fixture. The in-memory canonical-versus-parser
comparison above passed as a diagnostic; its inputs were synthetic. No
product install, VM, workflow dispatch or physical disk operation occurred.
No authorizing contract was added: the geometry gate still reports
`trusted_transaction_binding_unavailable`.

```text
python -m unittest auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_geometry_denies_guest_snapshot_without_host_transaction_binding auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_parse_kv_markers_rejects_echo_conflict_and_replay auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_parse_transaction_ledger_positive_and_negative
```

The next safe implementation requires a controlled real Windows product
preparation and a consistent host-owned pre-storage checkpoint, a verified
disposable image/backing chain and disk topology, and independent acquisition
and validation of the plan, baseline and ledger. It must state and establish
its producer trust boundary rather than treating guest IDs, digests, ACKs or
schema validity as authentication; later phases also need separately
revalidated ownership and exact geometry. The present infrastructure does not
demonstrate those prerequisites.

#### Canonical ledger parser follow-up (2026-12-25 03:37 UTC)

The follow-up to #619 parent
[`5a9a69c4362ea316ad0c2c9599eb327321db1fba`](https://github.com/LMhdez/gaslux/commit/5a9a69c4362ea316ad0c2c9599eb327321db1fba)
loads the existing live state validator and schema, then requires its actual
`succeeded`/`complete` terminal state. It rejects the former noncanonical
fixture, incomplete or reordered steps, unexpected fields, malformed states
and duplicate JSON keys. Missing/unusable validator dependencies fail closed.
The host Actions run ID is no longer compared to a nonexistent ledger
`recoveryRunId`; the returned plan ID and status are explicitly labeled
`guest_serial_untrusted`. The protected job installs `python3-jsonschema` for
its system Python, but that job was **not run** in this follow-up.

RED: the two focused parser tests against `5a9a69c4` showed the canonical
synthetic ledger rejected and the old noncanonical fixture accepted. GREEN:
both parser tests, the valid guest-snapshot deny test, malformed-geometry
test and lifecycle dry-run test passed (five unittest cases). Three existing
live-state tests for ordering, forged terminal states and unknown fields also
passed. YAML parsing, both modified protected-job Bash blocks' `bash -n`, and
`git diff --check` passed. Ruff still reports pre-existing violations in both
Python files, with no increase in rule counts.

```text
python -m unittest auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_parse_transaction_ledger_positive_and_negative auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_parse_transaction_ledger_rejects_noncanonical_fixture auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_geometry_denies_guest_snapshot_without_host_transaction_binding auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_verify_windows_geometry auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_dry_run_builds_all_six_phases_and_stays_unverified
python -m pytest -q -p no:cacheprovider auto_tests/tests/test_installation_contracts.py::test_live_state_rejects_out_of_order_and_incomplete_success auto_tests/tests/test_installation_contracts.py::test_live_state_rejects_forged_incomplete_terminal_states auto_tests/tests/test_installation_contracts.py::test_live_state_runtime_rejects_properties_outside_the_shared_schema
```

Local Windows `python -I` excluded the user-site `jsonschema` and correctly
failed closed; with that local dependency explicitly added for the test,
isolated parser/schema loading passed. This does not demonstrate Ubuntu's
package installation or guest execution. Schema validation is not producer
authentication, the serial ledger remains optional, and neither geometry
comparison nor `full_lifecycle_verified` can succeed without the independent
host binding described above. No VM, protected workflow or physical disk was
used.

#### Windows product preparation and pre-Linux checkpoint (2026-12-25 04:07 UTC)

At #619 head
[`00ba02e5520de44bc11e2cc1cea0339466897bf1`](https://github.com/LMhdez/gaslux/commit/00ba02e5520de44bc11e2cc1cea0339466897bf1),
the current protected lifecycle still starts its integrity collector in
Windows and then boots the live ISO; it has no phase that launches the Windows
product. Its private-media job checks out `main`, not the #619 candidate.
The host runner neither consumes the verified backing image's identity nor
independently binds its overlay chain and raw partition geometry to the plan.
In particular, when compressed media are used the checked digest is for the
compressed input, not a separately verified decompressed backing image.

The existing product unattended protocol's `reboot-ready` stage is **after**
Windows preparation and before the requested live boot, so it is a useful
sequencing point for a *pre-Linux* checkpoint; it is not a pre-Windows-write
checkpoint or an authenticated, frozen host capture. The existing automation
service deploys the product and drives the wizard over Windows SSH and VNC,
but it is coupled to configured, allowlisted Proxmox VMs and snapshot
restoration. It acknowledges `reboot-ready` and requests reboot through VNC;
it has no consumer that freezes and independently captures this Actions QEMU
overlay before Linux starts. The lifecycle QEMU invocation has no configured
SSH forwarding or VNC endpoint for that controller. Guest status/ACK and
collector hashes do not authenticate the emitting process.

Historical Windows labs are not a substitute: the
[`windows-x64-two-stage-firstboot` workflow](https://github.com/LMhdez/gaslux/blob/c26db28473520d8d43d4833a5f9c98eceef363e4/.github/workflows/windows-x64-two-stage-firstboot.yml)
exercises genuine Windows installation/boot and disposable COW experiments,
not the Windows Libertix preparation; its own job excludes Linux installation
and recovery claims. The experimental
[Windows transaction bridge](https://github.com/LMhdez/gaslux/blob/a4e089bf921a92fa9fd412308874e66c0933c589/auto_tests/tools/cachyos_windows_transaction_bridge.py)
cross-checks supplied documents read-only and expressly does not establish
their provenance or authorize writes.

Four existing focused unittest cases passed: the valid guest snapshot still
denies absent host binding, candidate/private-job isolation, lifecycle dry-run
and BIOS rejection before QEMU. No product, guest, protected workflow or
physical disk was executed, and no catalog or runtime authority was changed.
This is a blocked implementation, not evidence that media are unavailable.

```text
python -m unittest auto_tests.tests.test_gaslux_vm_guest_seed.VmGuestSeedTests.test_geometry_denies_guest_snapshot_without_host_transaction_binding auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_candidate_mint_probe_is_isolated_from_private_lifecycle auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_dry_run_builds_all_six_phases_and_stays_unverified auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_bios_lifecycle_rejected_before_outputs_or_qemu
```

The concrete dependency is an integrated disposable-QEMU controller that
can run a pinned, independently verified actual product through its real
interactive/acknowledgement path, stop it before any Linux boot, and acquire
a consistent host-owned overlay **and** OVMF checkpoint. It must validate the
regular-file ownership and full backing chain, independently read disk
identity/geometry and the actual generated plan, baseline, ledger and
transaction, and bind them to the controlled run under an explicit producer
trust model. Only then can a consumer enforce the pre-Linux checkpoint before
handoff. Existing guest serial or a newly added wrapper alone cannot supply
this boundary; using an existing shared Proxmox VM or running candidate code
with private-media secrets is not an acceptable shortcut.

#### Fail-closed pre-Linux handoff (2026-12-25 04:12 UTC)

At #619 parent
[`61f2d7ce59daea3c61fa8d933bdbdbb965ba912f`](https://github.com/LMhdez/gaslux/commit/61f2d7ce59daea3c61fa8d933bdbdbb965ba912f),
the geometry receipt was denied but the runner could still launch Linux after
a successful baseline. This follow-up denies the actual handoff before QEMU
starts, with `trusted_transaction_binding_unavailable`; subsequent phases
remain unexecuted. Dry-run command construction remains available and does
not verify or authorize a lifecycle.

The change is a safety gate, **not** the requested product checkpoint. The
baseline collector neither runs nor authenticates the product, and no
`reboot-ready` checkpoint has been captured. A real controller must connect
the product's bounded status/ACK sequence to this particular QEMU process,
verify the complete owned image chain and firmware state, and establish a
coordinated disk/NVRAM cut with a defensible guest-filesystem consistency
protocol. Pausing QEMU and copying files while Windows is running does not
alone establish that consistency. The status/ACK or guest serial cannot
authenticate producer identity or authorize Linux handoff. No guest or
protected workflow was run for this follow-up.

The focused unit test uses a simulated baseline and asserts that even a
successful baseline and guest-asserted transaction marker cannot start Linux,
in either interactive mode. It is not guest-boot evidence. On Windows,
`python -m unittest auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_linux_handoff_never_starts_without_host_transaction_binding auto_tests.tests.test_gaslux_vm_lifecycle_runner.VmLifecycleRunnerTests.test_offline_audit_requires_clean_exit_and_blocks_handoff_on_failure`
passed both tests. Running both complete lifecycle/geometry modules on Windows
failed one Linux `/dev`-specific test and two tests requiring `sh`; rerunning
with those three excluded passed 39 tests with one existing skip.

#### Windows return-collector phase coordination (2026-12-25 UTC)

At #619 parent
[`ecddbe61f7ab854056b2fa8c50dbc17087481e1d`](https://github.com/LMhdez/gaslux/commit/ecddbe61f7ab854056b2fa8c50dbc17087481e1d),
the baseline registered `GasluxIntegrityReturn` at every Windows startup with
`-ShutdownAfterCollection`. An additional Windows preparation boot would
therefore be mistaken for the post-Linux return and shut down prematurely.

The candidate makes host-phase coordination an explicit paired opt-in in the
research workflow and runner. The collector schedules the return and
post-uninstall tasks with a bounded serial wait; without the exact phase and
run ID request, the task defers without collecting, rescheduling or requesting
shutdown. The same opt-in makes the already-consumed baseline collector wait
for its own request before it registers the return task. The runner requests
each collector only in its corresponding Windows phase. It drains serial
output through EOF while waiting for the existing guest-initiated QMP shutdown
and zero QEMU exit, then rejects late
collector errors before offline BCD inspection. Coordinated Windows serial
output is capped at 8 MiB; overflow or missing EOF fails the phase.

This serial exchange is **timing coordination only**: it is neither an
authenticated guest producer nor transaction/image-chain validation. It does
not launch the product, prove `reboot-ready`, capture a checkpoint, or enable
Linux handoff. The unconditional `trusted_transaction_binding_unavailable`
gate remains closed. The future controller still needs independently verified
owned image/backing/geometry, product provenance and recovery, as well as an
authenticated guest transport. The protected workflow checks out trusted main,
not this candidate, and remains manually disabled; no real VM was run.

Local Windows PowerShell/Python tests exercised the generated collector with
mock serial/scheduler operations and the runner with mocked QEMU/QMP. A
platform-filtered run of the lifecycle, guest-seed and collector modules
completed 56 tests with 10 skips; the three excluded cases require Linux
`/dev` or `sh`. These tests do not establish guest boot or recovery evidence.

#### QCOW2 header and identity witness (2026-12-25 05:45 UTC)

The #619 candidate after
[`6bd9571d7fcd797596f562e8f295d4b8800acc7e`](https://github.com/LMhdez/gaslux/commit/6bd9571d7fcd797596f562e8f295d4b8800acc7e)
adds a limited host-side witness, consumed by the research lifecycle runner.
When the optional backing-image argument is supplied, the runner inspects a
two-layer QCOW2 header chain in an owned, mode-0700 POSIX workspace, records
file identities and a locally computed backing hash before launching QEMU, and
revalidates them after a clean baseline shutdown before offline BCD inspection.
Unexpected backing references, unsupported header features, file substitution,
hardlinks and observed backing changes fail closed. The workflow supplies the
backing image; its pre-existing `virt-customize` operation happens **before**
this witness and is not protected by it. The receipt explicitly reports source
authentication, transaction binding and checkpoint verification as false.

This is **not** authenticated image provenance, a complete QCOW2 integrity or
guest-partition geometry check, a product transaction binding, a coordinated
disk/OVMF checkpoint, or authorization for Linux handoff. The source hash is
captured locally, not authenticated against the downloaded media; the witness
does not validate firmware or seed images. Same-UID filesystem races between
inspection and later use remain possible. The unconditional
`trusted_transaction_binding_unavailable` gate remains closed.

On Windows, the platform-filtered lifecycle, guest-seed and Windows collector
modules ran 62 tests: 50 passed and 12 skipped. Three Linux `/dev` or `sh`
tests were excluded; the skipped cases include actual POSIX workspace and real
`qemu-img` coverage. Positive/negative header and mutation cases use synthetic
images; the runner consumer uses mocked QEMU. No protected workflow or guest
was run, and this is not boot, recovery or lifecycle evidence. The protected
workflow remained manually disabled at observation.

#### Pre-customization image-chain checks (2026-12-25 UTC)

The #619 candidate after
[`c10a744c4677327b02863d9662178c2fc40efab3`](https://github.com/LMhdez/gaslux/commit/c10a744c4677327b02863d9662178c2fc40efab3)
checks the owned backing header and local identity before creating the new
overlay, exclusively reserves the overlay path, and checks the resulting
two-layer chain before continuing. In the secret-free lifecycle step, it
checks the chain immediately before `virt-customize`, rechecks after that
command, and invokes the runner only on success. The runner retains its
pre-QEMU and post-baseline checks. The workflow now supplies the platform
environment variable used to validate the expected overlay name.

The image download/decompression and creation of a new empty overlay are not
guest installations; this does not authenticate the decompressed source,
verify all QCOW2 metadata, close same-UID TOCTOU races, validate firmware or
prove a checkpoint or product transaction. It neither grants Linux handoff nor
changes the unconditional `trusted_transaction_binding_unavailable` gate.
The protected workflow still checks out trusted main, not this draft.

Windows offline tests use synthetic headers and mocked processes; negative
cases reject invalid base headers/backing and invalid overlay backing before
`virt-customize` or a QEMU guest launch. The filtered lifecycle, guest-seed and
collector suite ran 66 tests: 54 passed, 12 skipped, with three Linux `/dev`
or `sh` cases excluded. POSIX ownership and real `qemu-img` coverage remain
unexecuted locally. No protected workflow or guest was run.

#### Synthetic image contracts in the existing VM matrix (2026-12-25 UTC)

The #619 candidate after
[`1b81095afc1f03c51b05257e46f52ace22a1ff1a`](https://github.com/LMhdez/gaslux/commit/1b81095afc1f03c51b05257e46f52ace22a1ff1a)
adds a branch-specific, dispatch-only offline contract job to the existing
active VM matrix workflow. It checks out the dispatch SHA without persisted
credentials and runs POSIX ownership, synthetic `qemu-img` and fail-closed
handoff tests inside a private workspace directory. It does not launch a guest,
access host block devices, or use media secrets. The pre-existing private-media
matrix still depends on the main-only plan and is skipped for this branch.
This job tests local structure and identity only; it cannot establish media
provenance, product binding, a checkpoint, or lifecycle completion.

The workflow and isolation assertions passed 11 local Windows tests; YAML
parsing confirmed the dispatch-only trigger and private-job dependency. Linux
and real `qemu-img` results require a run on the exact candidate SHA; no such
result is implied by these local tests. The disabled lifecycle workflow and
the unconditional Linux-handoff gate remain unchanged.

On 2026-12-25 06:21 UTC,
[run 51738703501](https://github.com/LMhdez/gaslux/actions/runs/51738703501)
at `00d1badb577a309c0d8221f56d2c2ab21ae5e6b6` passed 16 Linux tests with
no skips, including POSIX ownership/symlink checks and freshly created
`qemu-img` backing/overlay images. The private-media plan and VM jobs were
skipped. No guest ran; this does not establish product or recovery evidence.

### Nobara guest lifecycle follow-up (2026-12-24 20:34 UTC)

The existing [Nobara lab workflow](https://github.com/LMhdez/gaslux/actions/runs/51662571893)
was dispatched on `dev` at `e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`.
Its one QEMU/KVM job exercises the pinned Nobara ISO and disposable regular-file
disk lifecycle harness. The run was in progress at this observation; no result
is claimed. The harness explicitly uses synthetic Windows partitions/canaries,
does not boot genuine Windows, and reports full uninstall as not tested, so
even a passing run cannot satisfy Windows/Nobara dual-boot acceptance.

### Nobara guest lifecycle follow-up final result (2026-12-24 UTC)

The run completed successfully on `dev`
`e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`, not on the #619 candidate.
The QEMU/KVM job used the pinned `Nobara-44-Desktop-2026-12-11.iso`
(`a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af`)
and a disposable QCOW2 disk. The report records `install: PASS`,
`linux_first_boot: PASS` (`bootId: c4b29e3e-f484-4271-aaef-fa4b5409b49d`,
root `/dev/vda4`), `initramfs_grub_regen: PASS`,
`post_update_reboot: PASS` (`bootId: 8585c4a7-e73a-48f0-969b-633e2fe8e018`),
`efi_rollback: PASS`, and `windows_fixture_integrity: PASS`.
`package_update` is `PASS_NO_VERSION_CHANGE`, so this is not evidence of an
effective OS update. `full_uninstall` is `NOT_TESTED_IN_LAB_SCRIPT`. That lab
script did not boot genuine Windows; it uses synthetic Windows fixtures. The
private Windows media already exist and were used by protected lifecycle runs
`51656318600`, `51454444033` and `52632635771`. Genuine Windows/Nobara dual
boot remains unproven; it is not blocked on missing media.
This is useful guest evidence for Nobara installation, native Linux boots,
EFI rollback, and synthetic Windows-file preservation only; it does not prove
Windows/Nobara dual boot, full uninstall, or acceptance of #619.
[Run 51662571893](https://github.com/LMhdez/gaslux/actions/runs/51662571893) ·
[Evidence artifact](https://github.com/LMhdez/gaslux/actions/runs/51662571893/artifacts/17799574169) ·
[PR evidence comment](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8053385673)

### Host QEMU controller and pre-Linux cut, R4 (2026-12-25)

Host-only change on the stacked branch
`fix/611-lifecycle-transaction-binding-20261225`. PR #619 stays a draft and
base `main`; product C#, the protected job, `release-config.json`, the catalog
and the AC01-25 ledger are untouched.

New module `auto_tests/tools/gaslux_qemu_checkpoint_controller.py`:

- QMP keeps the `SO_PEERCRED` PID/UID proof and adds the process start time
  (`/proc/<pid>/stat`) and an optional pidfd, so a recycled PID cannot answer.
- VNC is allowed on a Unix socket inside the private 0700 workspace, or on
  `127.0.0.1` only when the listening socket inode belongs to the QEMU process.
  `0.0.0.0` and remote hosts are rejected. The RFB client accepts only security
  type None and treats the framebuffer as untrusted input (no pixel parsing).
- SSH uses a QEMU hostfwd on `127.0.0.1` with a host-chosen port, a per-run
  ED25519 host key injected into the overlay with `virt-customize`, and a
  pinned `known_hosts` line. `ssh_command` forces `StrictHostKeyChecking=yes`,
  public-key only and `BatchMode=yes`; `validate_ssh_options` rejects
  trust-on-first-use and password options.
- Media gate: `assert_guest_media_gated` and
  `build_phase_qemu_command(require_pre_linux_checkpoint=True)` refuse an ISO or
  live EFI disk in the QEMU command before the checkpoint verifies. The ACK is
  coordination only; this gate is the penhor.
- Cut: `capture_pre_linux_checkpoint` copies the overlay, the whole backing
  chain and `OVMF_VARS.fd` into an own 0700 directory (outside the deleted
  tmp), with dev/ino, size, SHA-256, QCOW2 header version, backing path and
  virtual size, plus the process and endpoint identity. `checkpoint_id` is the
  SHA-256 of the canonical manifest. `load_verified_checkpoint`,
  `verify_pre_linux_checkpoint`, `verify_checkpoint_copies` and
  `revalidate_checkpoint_sources` fail closed on any missing or divergent
  field, on a post-cut write, and on a missing decompressed source digest
  (`source_authenticated=false`).
- `create_linux_child_overlay` / `verify_linux_child_overlay` build the child of
  the checkpoint copy; the Linux guest boots only from that child.

Runner integration (`gaslux_vm_lifecycle_runner.py`):

- `load_verified_checkpoint` replaces the unconditional handoff skip. Without
  a verified checkpoint the handoff still skips with
  `skip_reason=trusted_transaction_binding_unavailable` and adds
  `handoff_blocker`. With a verified checkpoint the handoff (and later phases)
  use the child overlay, and only then is the ISO or live EFI disk referenced.
- The base Windows phase cuts the checkpoint after the clean QMP shutdown, and
  the temporary OVMF vars copy is replaced by the checkpointed bytes.
- The receipt adds `pre_linux_checkpoint`, `pre_linux_checkpoint_verified`,
  `pre_linux_checkpoint_blocker`, `linux_child_overlay` and real
  `checkpoint_verified` (true only with the complete object).
  `transaction_binding_verified` stays false until R5 binds the host artifact
  plan. `full_lifecycle_verified` and the workflow gate are unchanged (R6).

Probe: the dispatch-only job `qemu_controller_probe` at the end of
`.github/workflows/gaslux-vm-matrix.yml` runs only on
`fix/611-lifecycle-transaction-binding-20261225`. It uses the pinned Mint 22.3
ISO, QEMU TCG, no secrets and no product, and has not been dispatched yet. The
probe digest in `source_digest_scope` is the local base image digest, not the
pinned decompressed upstream source. Guest login is not verified by the probe.

### R4c-R4e: shutdown attempts and probe evidence (2026-12-25)

Three dispatches of `qemu_controller_probe`, all failed closed with
`guest_clean_shutdown_unverified` and no cut:

| Run | Head | Result |
| --- | --- | --- |
| [51815346038](https://github.com/LMhdez/gaslux/actions/runs/51815346038) | `8f3ba532` | QMP read timeout became the typed `qmp_read_timeout`; ACPI `system_powerdown` was ignored for 420 s |
| [51818577325](https://github.com/LMhdez/gaslux/actions/runs/51818577325) | `67c63fe2` | Enter on the default menu entry before the settle did not boot the menu |
| [51823671571](https://github.com/LMhdez/gaslux/actions/runs/51823671571) | `dcb9e8d3` | Screen frames kept; the guest is still on the GNU GRUB menu at t=300 s |

What the code now guarantees:

- A socket read timeout on QMP is `CheckpointError("qmp_read_timeout")`, never a
  raw `TimeoutError`, at the greeting, a command and the shutdown wait.
- Clean shutdown is guest-initiated: `request_console_poweroff` types
  `systemctl poweroff` on the guest text console over VNC key events, and ACPI
  is only the fallback. `request_clean_shutdown(clean_shutdown_requested=True)`
  does not send ACPI; a guest that does not stop raises
  `guest_clean_shutdown_unverified` and no checkpoint is captured.
- The probe stores `source-*.ppm` / `child-*.ppm` screenshots through QMP
  `screendump` and both serial logs as a workflow artifact. The images are
  evidence only; no code decision reads pixels.

Root cause observed in the evidence: the pinned Mint 22.3 ISO stops at its GRUB
menu. The menu waits for input, the serial log stops at the menu drawing, and
an ACPI power button sent while the guest is still in GRUB does nothing. The
Enter sent over VNC did not select the entry. The guest never reached a
console, so no clean shutdown and no cut could be proven.

### R4g: serial-gated boot and console poweroff (2026-12-25)

Probe change only; the controller keeps the same gate.

- The RFB handshake sends no key. The guest boots with `-m 4096`, and the probe
  waits on the serial log for `Linux version` for up to 120 s. Only while the
  serial log has no kernel does it press Enter over QMP `send-key`
  (`qcode: ret`), once every 3 s. No kernel in 120 s raises
  `guest_boot_timeout`: no shutdown and no cut.
- The poweroff keys (Ctrl+Alt+F2, `mint`, Enter, empty password, Enter,
  `sudo systemctl poweroff`, Enter) go to the VNC text console only after
  `linux login:` appears in the serial log. A guest without that prompt gets
  ACPI `system_powerdown` only, and the receipt reports
  `acpi_fallback_used`.
- `request_clean_shutdown` accepts `acpi_fallback_after_seconds`: with a
  console request pending and no `SHUTDOWN` event in that window it sends one
  ACPI `system_powerdown` and keeps waiting for the guest event. An invalid
  window is `acpi_fallback_invalid`. A guest that never stops still raises
  `guest_clean_shutdown_unverified` with no cut.
- New negative tests: no key before the kernel, Enter retry until the kernel,
  boot timeout with no shutdown, login prompt gates the poweroff keys, single
  ACPI fallback, invalid fallback window, and 4096 MiB of guest memory.

### R4h: the serial port is a socket, GRUB reads its keys there (2026-12-25)

Run [51830352623](https://github.com/LMhdez/gaslux/actions/runs/51830352623)
(r4g, `36ceb0bb`) failed closed with `guest_boot_timeout` after 120 s. The
artifact `source-serial.log` shows the GNU GRUB 2.12 menu with
`Start Linux Mint 22.3 Cinnamon 64-bit` highlighted and no kernel line. QMP
`send-key` with `qcode: ret` was accepted (about 35 retries) but GRUB ignored
every key: this live ISO takes its menu keys from the serial terminal, and the
serial port was a write-only `file:` chardev.

R4h therefore:

- starts the guest serial port as a writable chardev socket
  (`-chardev socket,id=serial0,path=<work>/source-serial.sock,server=on,wait=off`
  with `-serial chardev:serial0`), one per guest;
- connects to it, tees every byte to `source-serial.log` / `child-serial.log` so
  the evidence file is unchanged, and sends Enter as `\r` on that line;
- keeps every other rule: no key during the RFB handshake, Enter only while the
  serial shows no kernel, 120 s boot timeout, poweroff keys only after the
  serial login prompt, ACPI only as the alternative, no cut for a guest that
  does not stop.

New tests: the serial chardev is bidirectional and never a `file:` chardev, no
key before the kernel, one serial Enter per retry, boot timeout with no
shutdown.

### R4i: three keyboard channels and periodic screen evidence (2026-12-25)

Run [51834607360](https://github.com/LMhdez/gaslux/actions/runs/51834607360)
(r4h, `8ef05f81`) also failed closed with `guest_boot_timeout` after 120 s. Its
`source-serial.log` is byte-identical to the r4g artifact (3911 bytes): the
serial `\r` produced no guest output at all, so GRUB did not consume it either.
Two independent input paths were accepted by the host and ignored by the guest,
and the probe had no screenshot of the wait to tell a booted guest from a stuck
menu.

R4i keeps the same gate and rules, and adds:

- one Enter per retry on all three channels: the serial line, the RFB client
  (after a real framebuffer update request) and QMP `send-key`;
- `vnc_request_update`, so the RFB client behaves like a viewer that asks for
  pictures instead of a silent socket;
- a `screendump` every ten retries during the boot wait, saved as
  `source-boot-<n>.ppm` / `child-boot-<n>.ppm` and uploaded with the artifact.

The images are evidence only; no code decision reads pixels, and a guest
without a kernel in 120 s still fails as `guest_boot_timeout` with no cut.

Run [51839043465](https://github.com/LMhdez/gaslux/actions/runs/51839043465)
(r4i, `c0fd2e6b`) failed closed with `guest_boot_timeout` again, but its artifact
settles the root cause. `source-boot-010.ppm` and `source-boot-030.ppm` (taken
at retries 10 and 30) are byte-identical and show the **Linux Mint boot
splash**, not the GRUB menu: one of the three channels selected the entry and
the guest booted. The serial log is still the 3911-byte GRUB menu and no more,
because this live ISO boots the kernel with a graphical console only and never
writes a kernel line or a login prompt to `ttyS0`.

So the boot itself works and the remaining blocker is the proof channel: the
mandated `Linux version` / `linux login:` marker cannot appear on this media.
The next step is to add `console=ttyS0,115200n8` at the GRUB menu (press `e`,
append the argument on the `linux` line, Ctrl+X) before waiting for the serial
login, and then type the poweroff on that serial login. That needs one more
dispatch; it was not taken here because the mandate allows three attempts per
step and all three were used.

### R5: one host transaction id, one checkpoint barrier (2026-12-25)

Product change. The host owns the transaction id and every later document
carries the same 32-hex value.

- `App.xaml.cs` binds one transaction id at unattended startup
  (`UnattendedWorkflow.BindTransaction`). A second different id is refused.
- `InstallationEngine.Plan.cs` uses that id as the plan id when there is no
  recovery run id, refuses a recovery run id that disagrees with it, creates the
  durable ledger with the same value and checks `state.planId`.
- `InstallationEngine.Cancellation.cs` adds the Linux media barrier
  `RequireLinuxMediaCheckpointBarrierAsync`: before the plan is published to the
  live root, the plan must be bound to the transaction and the controller must
  acknowledge the `checkpoint-required` stage with a 64-hex `checkpointId`. A
  missing or malformed checkpoint publishes `linux-media-checkpoint-barrier` and
  stops. `InstallationEngine.Bios.cs` calls the guarded publish.
- `Helpers/UnattendedWorkflow.cs` writes `transactionId` in every status, reads a
  structured acknowledgement (`schemaVersion`, `sequence`, `transactionId`,
  optional `checkpointId`) and still keeps the 180 s deadline. A bare integer, a
  malformed document or another transaction never acknowledges a stage. The
  checkpoint id is bound once and cannot change.
- `Libertix.Tests/UnattendedTransactionBindingTests.cs` covers the id format,
  the rebind refusal, the status document, the structured acknowledgement, the
  checkpoint format and the unbound refusal.

Python side: `host_transaction_binding` proves one id in the plan, the state
ledger and the acknowledgement, and reports a checkpoint id only when it is
well formed. The lifecycle runner takes `--installation-plan`,
`--installation-state` and `--acknowledgement`, writes
`owned_image_chain.transaction_binding_verified` and
`transaction_binding_report`, and requires that binding for
`full_lifecycle_verified`.

R6: the protected job's `full_lifecycle_verified` gate now also requires
`owned_image_chain.transaction_binding_verified`, 
`owned_image_chain.checkpoint_verified` and `pre_linux_checkpoint_verified`.
Product and per-run SSH key injection into that job, the integrated probe and
`release_eligible` remain open until the probe is green.

The new `product_windows_acceptance` job at the end of
`.github/workflows/gaslux-vm-matrix.yml` compiles `Libertix.sln` with MSBuild on
`windows-2022` and runs `Libertix.Tests`. It is the R5 build and test evidence;
the local VM has no .NET Framework 4.8 toolchain. GitHub only dispatches a
workflow that already exists on the default branch, so the job lives in the
existing matrix workflow instead of a new file.

### R4k: the live bootstrap disk gives the guest a serial console (2026-12-25)

The R4i note above is wrong on one point, and this step fixes the cause. The
frames `source-boot-010/020/030.ppm` are byte-identical and show the Linux Mint
plymouth splash: the guest did boot. The serial log stuck at the 3911-byte GRUB
menu because the ISO boot entry uses `quiet splash` with a graphical console
only. A booted guest without `console=ttyS0` can never print `Linux version` or
`linux login:`.

R4k boots the same verified ISO kernel with a serial console, using the
existing, already-tested `build_live_boot_efi_disk` from
`gaslux_vm_lifecycle_runner.py` (run 51714971866 showed `Linux version` and
`linux login:` with it):

- a disposable GPT EFI disk with `grub-mkstandalone` and a grub.cfg that sets
  `timeout=0` and passes `console=tty0 console=ttyS0,115200n8`,
  `systemd.log_target=console` and `systemd.wants=serial-getty@ttyS0.service`
  to the ISO `casper/vmlinuz`;
- the disk is attached at `ide.3` with `bootindex=1` and `snapshot=on` (its
  writes are discarded), the ISO at `ide.1` `bootindex=2` and the OS overlay at
  `ide.0` `bootindex=3`;
- the boot wait sends no key and waits for `Linux version` and `linux login:`
  on the serial socket;
- after the login prompt the probe logs in as `mint` on ttyS0 and types
  `sudo systemctl poweroff` only after the shell prompt; the VNC text console
  is the fallback when no shell prompt appears, and ACPI stays the last
  alternative after 90 s. A guest that does not stop still fails closed with
  `guest_clean_shutdown_unverified` and no cut;
- the child gate covers both media: the ISO and the bootstrap disk appear in
  the child command line only after the checkpoint verified.

The probe job installs `grub-common grub-efi-amd64-bin mtools dosfstools gdisk`
for the bootstrap disk. New tests: the grub.cfg content, the device boot order,
no key during the boot wait, the serial login and poweroff sequence, the empty
password path, the login failure stop and no command before the login prompt.

### R4l: serial login and QMP wait fixes after the first bootstrap run (2026-12-25)

Run [51847258016](https://github.com/LMhdez/gaslux/actions/runs/51847258016)
(r4k, `f738553`) booted the live ISO kernel with `console=ttyS0`: the serial log
shows `Linux version 6.14.0-37-generic`, the full command line, the userspace
boot and `linux login:`. The guest and the serial console now work. The run
failed closed (no cut) for two reasons found in the job log:

1. `mint` on ttyS0 got `Password:` then `Login incorrect` for the empty
   password. The probe sent the Enter at once, and `login` may flush its input
   queue right after it prints the prompt, so the Enter was lost. `mint` is the
   live user with an empty password (Linux Mint 22 release notes). The helper
   now sleeps 2 s before sending the empty password and retries the login once
   only when getty shows a fresh `linux login:` prompt.
2. The 90 s ACPI fallback raised `qmp_read_failed: system_powerdown: cannot
   read from timed out object`. `socket.makefile()` is poisoned by a read
   timeout, so the reader could not send the fallback or read the later
   SHUTDOWN event. `QmpLineReader` keeps its own buffer over the socket, so a
   timeout no longer breaks the next read or command.

Also: the bootstrap build runs with file descriptor 1 on `/dev/null`, because
`sgdisk` and `mkfs` wrote into the tee'd `evidence-probe.json` (the R4k artifact
held 496 bytes of warnings instead of the receipt).

New tests: QMP reader after a read timeout, ACPI fallback after a read timeout,
the 2 s password delay, the one-retry login and the retry refusal without a new
prompt.

### R4m: noprompt lets the verified live shutdown finish (2026-12-25)

Run [51850650422](https://github.com/LMhdez/gaslux/actions/runs/51850650422)
(r4l, `2711cfe`) got the Mint kernel and `linux login:` on ttyS0 and started a
real systemd shutdown: the serial tail shows
`Reached target shutdown.target - System Shutdown`, then `casper.service`
printed `Please remove the installation medium, then press ENTER:` and waited.
The guest never powered off, so no QMP SHUTDOWN event came in 240 s and the
probe failed closed with `guest_clean_shutdown_unverified` (no cut). The serial
login with the empty `mint` password still got `Login incorrect` on both
attempts; the VNC text console request and the 90 s ACPI fallback are the
channels that started the shutdown. The QMP reader fix worked: no
`qmp_read_failed` this time.

R4m adds `extra_boot_args: str = ""` to `build_live_boot_efi_disk` and passes
`noprompt` from the probe, so the casper shutdown does not wait for a key. The
serial login attempts stay, the VNC console stays the fallback, ACPI stays the
last alternative after 90 s and any ACPI use is reported in the receipt. Extra
arguments must be plain tokens; anything else raises `HarnessError`.

New tests: the grub.cfg carries `noprompt` and a crafted extra argument is
refused.

### R4n: the cut accepts the exited QEMU after the clean shutdown (2026-12-25)

Run [51852555019](https://github.com/LMhdez/gaslux/actions/runs/51852555019)
(r4m, `58457ba`) completed the first full guest clean shutdown of the probe.
The serial log shows the command line with `noprompt console=tty0
console=ttyS0,115200n8`, `Linux version 6.14.0-37-generic`, `linux login:`,
the two serial login attempts with `Login incorrect`, the tty2 console
request, then `systemd-poweroff.service - System Power Off`, `Powering off.`
and `reboot: Power down` at 273 s. QEMU exited with code 0 and the probe
reached the cut.

It then failed closed with `process_unavailable: 4424`: the checkpoint capture
called `assert_process_identity` on the source QEMU, which had just exited
because the guest powered off. The capture now takes `allow_exited_process`
(default False). With it, a missing `/proc/<pid>` is accepted and a live PID
must still match the recorded start time (no PID reuse); the manifest records
`process.exited_at_capture`. The probe sets the flag because the clean
shutdown already proved the process. Without the flag a missing process still
fails closed.

New tests: capture refuses an exited process by default, accepts it with the
flag and records it, and a live process is recorded as alive.

### R4o: the probe copies OVMF code into its owned workspace (2026-12-25)

Run [51854432276](https://github.com/LMhdez/gaslux/actions/runs/51854432276)
(r4n, `0f60a5e`) passed the exited-process check and failed closed with
`checkpoint_file_unowned: /usr/share/OVMF/OVMF_CODE_4M.fd`. The controller
records the hash of an owned regular file, and the packaged firmware code is
root-owned. The probe now copies the firmware code into its private workspace
(`OVMF_CODE.fd`, mode 0444) and passes that copy to QEMU and to the capture,
like the OVMF vars copy. The ownership rule of the controller is unchanged.

### R6: protected-job integration and stack convergence (2026-12-26)

The R4o probe receipt is published on #619 (comment 8090370564). The final
candidate branch `fix/611-lifecycle-final-r6-20261226` merges the #668
acceptance hardening and adds the R6 protected-job integration. No protected
run exists for this commit yet; `full_lifecycle_verified` and
`release_eligible` remain false until that real run passes.

Binding finding fixed (`gaslux_qemu_checkpoint_controller.py`):

- A 64-hex `checkpointId` in the ACK is no longer proof of a checkpoint.
  `host_transaction_binding(plan, state, ack, checkpoint=..., run_id=...)`
  verifies that the ACK checkpoint id equals the checkpoint the controller
  captured and verified, that the checkpoint carries the same 32-hex
  `transaction_id`, and that the checkpoint belongs to the same run.
- The checkpoint manifest stores `transaction_id` (set at capture from the
  plan/state/ACK that agree); `verify_pre_linux_checkpoint(...,
  transaction_id=...)` refuses a missing or different value.
- `host_transaction_id()` reports an id only when plan, durable state and ACK
  agree. New negative tests cover a valid-but-forged checkpoint id, a missing
  captured checkpoint, a checkpoint from another run, a checkpoint without a
  transaction id and a divergent ACK transaction.

Product bound to the exact SHA:

- New `product_candidate_build` job (windows-2022, no credentials) compiles
  `Libertix.sln` and runs `Libertix.Tests` at the exact run SHA, writes
  `product-build.json` (`schema=gaslux-product-build-v1`, `candidate_sha`,
  `exe_sha256`) and uploads `gaslux-product-candidate`.
- The protected lifecycle job downloads that artifact, copies it to its
  private workspace, passes `--product-exe/--product-manifest/--product-sha256`
  to the runner, and writes the executable to the seed disk. The runner
  recomputes the executable SHA-256 and requires manifest SHA = pinned SHA =
  actual SHA and manifest candidate = run SHA. The receipt carries `.product`.
- The matrix workflow's `product_windows_acceptance` job now also writes the
  same manifest and uploads `gaslux-product-build`.

Per-run SSH keys and guest authentication:

- `--ssh-run-keys` prepares a per-run ED25519 host key and client key, pins the
  host key in `known_hosts`, and passes a loopback-only QEMU `hostfwd` to the
  Linux phases. `SshEndpoint.validate()` refuses a missing pin or unknown host
  key. The runner checks the forwarding listener owner for each Linux phase and
  reports `.ssh_transport`.
- `prove_ssh_guest_authenticated()` is the controller helper for key-only,
  pinned-host SSH login with a per-run token and run id; it refuses
  trust-on-first-use, unknown hosts and password authentication. It is tested
  with real keygen and a fake SSH client. The protected Mint/Zorin flow does
  not assume `sshd` is present in the installed guest, so the gate does not
  claim SSH guest login.
- Effective guest authentication is proven on the serial console: after login
  and `sudo -i`, the guest must print
  `GASLUX_GUEST_AUTH=<effective user>:<boot id>:<run id>` from a split printf
  command. The runner requires effective user `root` and the exact run id. The
  receipt carries `.guest_authentication` (methods, proofs, run id) and the
  gate requires `.guest_authentication.authenticated == true`.

Source provenance:

- The private-media download step recomputes the SHA-256 of the decompressed
  base image. A raw QCOW2 base image must equal `GASLUX_PRIVATE_WIN_MEDIA_SHA256`.
  A compressed `.zst` image must equal the new trusted reference secret
  `GASLUX_PRIVATE_WIN_DECOMPRESSED_SHA256`; a missing reference fails closed
  before QEMU. The runner recomputes the backing SHA-256 again against
  `--decompressed-backing-sha256` and stores it in the checkpoint, so
  `source_authenticated` is real for that run.

Barrier, downloads and the final gate:

- `assert_guest_media_gated` is tested on both `uefi-gpt` and `bios-mbr`
  command builders; the runner still rejects BIOS/MBR before any guest starts.
- The matrix workflow pins `tailscale/github-action` to
  `6cae46e2d796f265265cfcf628b72a32b4d7cade` and bounds the private-media
  download to 2400 s (three resumable attempts). The Mint ISO download keeps
  1800 s for 3,091,660,800 bytes (>= 1.72 MB/s); the private base image needs
  the same 2400 s as the protected job and resumes partial files.
- The protected job's `jq` gate additionally requires
  `.owned_image_chain.source_authenticated == true`,
  `.owned_image_chain.transaction_binding_report.checkpoint_verified == true`,
  `.pre_linux_checkpoint.transaction_id != null`,
  `.guest_authentication.authenticated == true`, `.product.verified == true`,
  `.ssh_transport.fingerprint_pinned == true` and
  `.ssh_transport.forward_owner_verified == true`, together with the run/head/
  base binding from #668.

Local checks: `test_gaslux_qemu_checkpoint_controller`,
`test_gaslux_vm_lifecycle_runner`, `test_gaslux_vm_guest_seed` and
`test_gaslux_vm_matrix_workflow` = 123 tests OK (skipped=2: need `qemu-img` /
`qemu-system-x86_64`, which the `workflow_contract` job on a PR to `main`
installs and runs).

### AC2 — the real product runs inside the Windows guest (2026-12-26 UTC)

The protected job no longer only copies `GASLUX.exe` to the seed disk. The
same guest collector that already emits the integrity markers starts the real
compiled product in the baseline Windows boot:

1. The collector locates `GASLUX.exe` on the `GASLUXSEED` volume, hashes it
   (the seed image is a small MBR disk with one FAT16 LBA data partition and no
   active flag: Windows gives a drive letter only to a partition, not to a bare
   superfloppy, and an active partition can disturb the Windows boot manager)
   and requires the size and the bound SHA-256. The expected digest comes from
   the verified build manifest as `-ExpectedProductSha256`, and a mismatch
   throws before `Start-Process` runs the product. The guest also normalises
   the real `SystemDrive` form (`C:` and `C:\`) before it reads the system
   disk for the destructive consent; `PowerShell.Tests/LinuxMediaConsent.Tests.ps1`
   exercises both behaviours with mocks.
2. It writes `%ProgramData%\Libertix\Automation\gaslux-unattended.json` and
   starts `GASLUX.exe --unattended --unattended-config <path>`.
3. Every boot, before the host phase request, the collector publishes
   `GASLUX_BOOT_FORENSICS_V1` (base64 JSON): uptime and the recent Windows
   `System` events 41, 1001, 1074, 6008, 6005, 6006 and 6013 with their provider
   and first properties. Event 1074 names the process that requested a restart,
   41/1001 name a bugcheck and its code, and 41 with a zero bugcheck code or 6008
   means the machine reset without a Windows shutdown. That separates a
   deliberate restart, a crash and a firmware or host reset after the fact.
4. Before it runs the product, the baseline collector proves the firmware variable
   path on its own throwaway variables and prints one `GASLUX_NVRAM_PROBE` line
   per step: the `SeSystemEnvironmentPrivilege` result (`privilege`), the reads of
   `BootCurrent`, `BootNext` and `BootOrder` with their stored attributes, a new
   `NV|BS|RT` variable in the global namespace, an in-place rewrite of it, the
   same write in a private vendor namespace, a volatile `BS|RT` variable, the
   deletes, and finally the product's own `BootNext` write with its read-back.
   Only runtime-valid attribute sets are used: a variable without
   `EFI_VARIABLE_RUNTIME_ACCESS` cannot be written after `ExitBootServices`, so
   its rejection would prove nothing about OVMF. Every write has a `begin_`
   marker before it and a result after it, and every P/Invoke reports the Win32
   error from inside its own managed frame, so a later PowerShell command cannot
   replace the last-error value. The guest always restores or deletes what the
   probe wrote. A protected run failed the write with Win32 error 87
   (`ERROR_INVALID_PARAMETER`), and a later run reset the guest right after the
   product reached `compatibility-running`, so the last line before a reset
   names the exact firmware call and not the product.
5. The runner refuses an OVMF code image and vars template from different
   builds (4 MiB with 4 MiB, Secure Boot with Secure Boot), because a mixed pair
   gives the guest a variable store the code does not describe.
6. Before it runs the product, the baseline collector cancels any pending Windows
   restart and disables the update services and the bugcheck auto-reboot, so the
   disposable guest cannot restart in the middle of the phase. Every step is best
   effort and changes no installation result.
7. It polls `gaslux-unattended.status.json`. Each new stage must increment the
   sequence by exactly one. The collector writes the matching structured
   acknowledgement, so the product never waits on a human click. The only
   dialog in the unattended path, the destructive-install warning, does **not**
   treat the stage ACK as consent. At `warning-ready` the ACK must also carry
   `consent {transactionId, disk, operation: "destructive-install"}`. The guest
   reads the disk number and `UniqueId` of the system disk (the same source as
   the compatibility preflight) and the product compares that value with its
   own verified system disk. The consent is bound once. A missing, wrong,
   different-transaction or repeated consent keeps the dialog open until the
   deadline and then fails the run. The interactive keyboard path is unchanged.
4. At `reboot-ready` the collector emits the transaction id and the written
   ACK. A written ACK is not an accepted ACK: the collector waits for the
   product to exit, requires exit code 0, requires that the final status is
   still this `reboot-ready` sequence (no `failed` stage) and only then emits
   `GASLUX_PRODUCT_EXIT_CODE=0`, `GASLUX_PRODUCT_ACK_CONSUMED=1` and one
   `GASLUX_PRODUCT_OBSERVATION_V1` receipt that holds the product executable
   SHA-256, the acceptance fields and the SHA-256 of the plan, the ledger, the
   baseline and the transaction file read from the guest volume.
   `parse_product_run` and `verify_executed_product` reject a run without the
   clean exit and the consumed ACK.
5. The guest then requests its explicit clean shutdown. The host verifies the
   QMP shutdown, the normal exit, the offline BCD, and captures the verified
   pre-Linux checkpoint with the guest transaction id.
6. After the QEMU process has exited, the runner reads
   `%ProgramData%\Libertix\UefiRecovery\<id>\installation-plan.json`,
   `installation-state.json` and `storage-before-installation.json` from the
   stopped overlay with libguestfs (read-only). The digests must equal the
   guest receipt, both documents must carry the same `planId`, the plan
   `runtime.recoveryRunId` must match, and the plan must fit the qcow2 virtual
   disk size (`verify_plan_geometry`).
7. The host keeps two separate documents. `product-reboot-ready-ack.json` is
   the exact ACK the product accepted: it has exactly `schemaVersion`,
   `sequence` and `transactionId`, is written byte for byte from the guest
   ACK and is published with its SHA-256. `controller-checkpoint-ack.json` is
   the later host receipt: schema `gaslux-controller-checkpoint-ack-v1`, run
   id, transaction id, plan id, plan/ledger/baseline digests, the quoted ACK
   sequence and SHA-256, the captured `checkpointId` and
   `linuxMediaAuthorized: true`. The receipt never claims it was accepted by
   the product, and the product ACK never contains a checkpoint field.
   `build_controller_checkpoint_ack` refuses an ACK with any extra field.
   `verify_checkpoint_chain` recomputes each causal step from the documents
   (`product_ack_exact`, `product_transaction`, `plan_binding`,
   `ledger_binding`, `product_ack_consumed`, `controller_receipt_quotes_ack`,
   `checkpoint_binding`, `linux_media_authorization`, `no_circular_dependency`)
   and the gate
   requires `checkpoint_chain.verified` and
   `network_isolation_verified`. `host_transaction_binding` still checks the
   receipt against the captured checkpoint and the run id.

Ordering has no circular dependency on the supported UEFI path:

- Windows preparation, plan and ledger creation, and `reboot-ready` finish
  **before** the clean Windows shutdown. The `reboot-ready` ACK does not need
  a checkpoint id.
- The checkpoint is cut **after** that shutdown, from a stopped guest, so its
  bytes are consistent. It carries the transaction id but no Linux media has
  booted yet.
- The checkpoint ACK is produced **after** the capture and verification. The
  product does not need it to prepare Windows.
- Linux media reaches a QEMU process only for the `linux_install_handoff`
  phase, from the child overlay of the verified checkpoint
  (`assert_guest_media_gated`).
- The product's own `checkpoint-required` barrier stays a BIOS-path gate. The
  harness rejects BIOS/MBR before any guest starts, so it cannot deadlock the
  supported path. If a future BIOS harness needs it, the cut has to become a
  live QMP snapshot before the in-Windows publish; that is not claimed here.

Provenance of the private Windows media:

- `GASLUX_PRIVATE_WIN_MEDIA_SHA256` pins the downloaded object. If that object
  is a raw QCOW2 file, it is also the decompressed reference and no second
  secret is needed.
- If the object is `.zst`, the compressed digest cannot yield the decompressed
  digest. No other trusted reference for the decompressed image exists in the
  repository, so `GASLUX_PRIVATE_WIN_DECOMPRESSED_SHA256` is necessary for
  that transport. It is not a duplicate: it pins the bytes QEMU actually
  opens. Storing the media as raw QCOW2 removes the need for it.

SSH and serial proof are distinct:

- The serial `GASLUX_GUEST_AUTH=root:<boot id>:<run id>` marker proves the
  effective guest user after a console login. It is not cryptographic guest
  authentication and it is not shown to the Windows guest.
- `prove_ssh_guest_authenticated` is the cryptographic path: per-run ED25519
  client key, pinned host key in `known_hosts`, loopback-only forwarding and a
  run-bound token. The Mint/Zorin guest is not assumed to run `sshd`, so the
  receipt keeps the two facts separate and the gate requires the serial proof
  for the Linux phase.

Guest network and the real Linux update:

- The Windows product needs the signed catalog and the ISO download, and the
  installed Linux update needs its package repositories. Only
  `base_windows_boot` (product) and `update_apply` (package update) receive a
  NIC. Both use QEMU user networking with no host forwarding, no inbound port
  and no host filesystem export. No other phase has a NIC.
- QEMU user networking maps the guest gateway `10.0.2.2` to the host loopback.
  Before an egress phase starts, `audit_guest_network_isolation` reads
  `/proc/net/tcp{,6}` and fails closed if a host loopback listener exists other
  than the local DNS stubs (`127.0.0.53:53`, `127.0.0.54:53`, `[::1]:53`). An
  unreadable table or a malformed row also fails closed; the audit never
  reports isolation it did not read.
- The same audit checks the real QEMU arguments: exactly one
  `user,id=gasluxnet` netdev, the matching virtio device, and no `hostfwd`,
  `guestfwd`, `-virtfs`, `-fsdev`, `-redir`, `-smb`, tap or bridge argument.
  The audit runs again right after QEMU starts, so a listener that appears
  while the guest NIC is live also fails the phase. Both audits are recorded
  per phase and `network_isolation_verified` is required by the gate.
- The protected job brings Tailscale down after the media download and
  verifies `BackendState == "Stopped"` before any QEMU process starts, so the
  guest cannot reach the private tailnet.
- The hosted runner also starts `sshd` on `0.0.0.0:22` and `[::]:22`, which
  the guest could reach through `10.0.2.2`. The protected job stops, disables
  and masks `ssh.service` and `ssh.socket` (and the `sshd` aliases) before the
  harness runs, because this throwaway runner needs no inbound SSH. It then
  audits the same loopback listener table as the harness and fails closed if
  any listener outside the DNS allowlist remains. Port 22 is never added to
  that allowlist. A failure after the media step prints only sanitized
  diagnostics: the host listener table and the per-phase gate results.
- ISO download on the host happens before the checkpoint, but boot and
  installation remain gated: media is attached only for
  `linux_install_handoff`, only with a verified pre-Linux checkpoint, from the
  child overlay (`assert_guest_media_gated`). The Windows product only stages
  the ISO on a data partition; it does not boot it.
- The update is a real `apt` upgrade on the installed system
  (`update_apply`), and `update_verify` requires a changed package version and
  a new boot id. Nothing is simulated.

Windows geometry and the authorized resize:

- The plan is created by the product from the live Windows geometry. The host
  now re-checks it against the observed disk: `disk.sizeBytes` and
  `allocation.sizeBytes` must equal the qcow2 virtual size, every protected
  extent must be sector aligned and inside the disk, the installer extent must
  not overlap Windows, boot or recovery, staging must be at least the final
  size, and the Linux size must be at least the policy minimum. A plan that
  cannot exist on the disk stops the run before any Linux boot.

Remaining unverified items (honest limits):

- No protected run has executed this path yet: it needs the enabled workflow,
  the private media and the run secrets. The WPF product launched by a SYSTEM
  startup task in session 0, the in-guest download time and the five-phase
  budget are proven only by that run.
- The Windows guest gets egress-only user networking for the baseline product
  phase, because the product downloads its signed catalog and ISO. There is no
  host forwarding and no inbound port. This is a deliberate change from the
  network-free probe and is limited to that phase.
- `release_eligible` stays false.

CI result of the previously ignored PowerShell tests (run 51943276611,
2026-12-26): `test_windows_integrity_collector` passed on windows-2022. The
Pester suite ran and reported 7 pre-existing failures in the BootGuardian,
native-taskkill and offline-registry helper tests. They are reported with
`continue-on-error` and are not caused by the lifecycle code; the collector
and product contracts stay blocking. They need a separate fix before the
Pester suite can become a gate.

### AC2b — Pester baseline and session 0 (2026-12-26 UTC)

The seven Pester failures were compared with `main`: `PowerShell.Tests/`,
`BootGuardian/` and `Scripts/` are byte-identical to `origin/main`
(`git diff origin/main -- PowerShell.Tests BootGuardian Scripts` is empty), so
the failures are pre-existing and not caused by #611. The cause is the host:
the suite compiles embedded firmware fixtures with CodeDom and loads the native
sharing helper with `Add-Type`, which needs .NET Framework. The step ran under
`pwsh` (PowerShell 7). It now runs under Windows PowerShell 5.1 with Pester
5.7.1 and no `continue-on-error`. The suite is a required step.

Unattended session 0:

- `SupportReportDialog` logs and returns instead of opening a modal window.
- `MainWindow.OnClosing` allows the close without the confirmation dialog, so
  the shutdown triggered after `reboot-ready` is not blocked.
- After the controller accepts `reboot-ready`, the product requests its own
  clean exit. Plan, state and ACK files remain on disk for the offline audit.
- The destructive warning requires the explicit consent described above; the
  plan creation re-checks that the bound consent covers the plan id and the
  plan's own system disk.
- Timeouts stay as they are: 3600 s product deadline, 4200 s phase deadline,
  240 min job timeout. The real values are only proven in the protected run.

### Protected FULL receipt gate (2026-12-29 UTC)

At main `955f7c1c206d1e007c917a8b174b1175a57246e6`, the final FULL receipt
check piped the preceding boolean conjunction into jq's `all` instead of
checking checkpoint steps. The local repair scopes that pipe to the checkpoint
steps and requires a nonempty array of individually verified entries. All other
FULL checks and the baseline-only contract are unchanged. The workflow test
runs the actual jq command against synthetic receipts; it does not run a VM.
The PR contract step fails if jq is absent or either unittest command fails.

LMHDEZ's [prior baseline receipt](https://github.com/LMhdez/gaslux/actions/runs/52615585593/artifacts/18187344589)
recorded a Windows collector stall before product execution.
[Run 52632635771, attempt 1](https://github.com/LMhdez/gaslux/actions/runs/52632635771)
passed the protected Mint / Windows 11 UEFI/GPT baseline gate at 23:29:38 UTC.
The [public receipt](https://github.com/LMhdez/gaslux/actions/runs/52632635771/artifacts/18192917671)
archive SHA-256 is `e97d83ae6e16fc5d047250cf80273d81047ae5005f721feab354e1924deab6f9`.
The receipt binds to the main SHA above and records verified Windows boot,
network isolation and the pre-Linux checkpoint, plus execution of the
SHA-bound product, a consumed product acknowledgment and exit code 0.
All five downstream phases were skipped. `full_lifecycle_verified` is
false: this is not Linux installation, Windows return, recovery or release
evidence. The local FULL repair was not used by this baseline run.

The startup hard-cap test added in #764 used a positional sequence of
monotonic-clock values. #769 added a clock read before the first serial
poll, so the fixture advanced past the startup deadline before delivering
its heartbeat. The same failure was visible in
[#773 run 52624035898](https://github.com/LMhdez/gaslux/actions/runs/52624035898)
and [#774 run 52639086263](https://github.com/LMhdez/gaslux/actions/runs/52639086263).
Later #773 results masked it when the second suite exited successfully.
The revised test advances a fake clock during serial reads and checks that
the heartbeat extends the startup wait only to the overall cap. No runtime
deadline, servicing budget or authority changes.

### Protected Mint Windows-preparation diagnostics (2026-12-30 UTC)

For the Mint / Windows 11 UEFI/GPT protected job, [baseline run 52632635771](https://github.com/LMhdez/gaslux/actions/runs/52632635771)
(`955f7c1c206d1e007c917a8b174b1175a57246e6`) and
[FULL run 52642381570](https://github.com/LMhdez/gaslux/actions/runs/52642381570)
(`d6bc1a8075dbfe5ad3b132c93e45267e52587caa`) reached `reboot-ready` about 258
and 334 seconds after `installation-started`. The latter failed offline
product provenance. [FULL run 52649430331](https://github.com/LMhdez/gaslux/actions/runs/52649430331/artifacts/18199938891)
(same source SHA) stopped after 720 seconds without qualifying progress after
`installation-started`; it did not measure the guest mini-ISO. All three
confirmed KVM. Neither FULL run entered Linux, and the later stall's cause
is unknown.

The collector now binds telemetry to both the plan ID and the nested
`runtime.recoveryRunId`. It observes only increasing ledger revisions and
increasing size of the exact UEFI mini-ISO in the transaction's `live-media`
directory, not the shared downloads directory. The bound plan's
`distribution.liveIsoUrl` leaf is validated separately and accepts only the
exact current `gaslux-installer-uefi.iso` name or the exact legacy
`libertix-installer-uefi.iso` source URL name; unknown names fail closed. The
watched destination is always the exact branded transaction file
`live-media\gaslux-installer-uefi.iso`, matching the pinned current installer's
`$InstallerIsoName`. A legacy URL changes only the local-filepool source name,
never the staged destination, and a legacy-named decoy in `live-media` is
ignored. The Windows product publishes
a best-effort transaction- and sequence-bound diagnostic after consuming the
`installation-started` ACK. The host only records the exact serial line, as
`guest_reported_installation_started_ack_consumed`. The stdout milestones and
public receipt share an allowlisted progress projection, alongside QMP's KVM
confirmation; mini-ISO sizes over 2 GiB are ignored and cannot extend idle.
Malformed collector ACKs fail closed with a fixed diagnostic; the failure log
does not expose the trailing guest text or an unterminated serial line.
Malformed servicing heartbeats and serial timeouts likewise expose fixed
phase error codes. The workflow does not replay private serial excerpts or
exception strings; it reports the count of accepted servicing heartbeats.
The public mini-ISO provenance projection separates host expectations and
match flags from format-validated `guest_reported_*` values. It preserves
well-formed mismatches for diagnosis and omits malformed values. The private
provenance and acceptance gate are unchanged.
An absent witness is unknown, not a failed ACK. The witness
does not refresh idle time or replace the existing `reboot-ready` ACK. None
of these fields grants installation or recovery authority.

The change does not modify timeout values, firmware support, signed media
validation, rollback or the baseline/FULL acceptance predicates. Local
fixtures exercise the collector and host watchdog, not a protected guest.
Any later protected run needs a newly built, SHA-bound product and matching
signed dev media for its source; no such run was dispatched for this change.
