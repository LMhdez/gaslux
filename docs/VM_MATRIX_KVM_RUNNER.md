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

### Geometry contract audit (2026-12-24 18:20 UTC)

At `1f0bf70ad37d06e3ee3b02921407e1c2f9937fa6`, no comparator behavior was
changed. A non-mutating Python probe confirmed that matching malformed strings
are accepted and an unbound shrink example is rejected; the example is not a
validated installation plan or evidence that its shrink is authorized.

The production plan schema and validator define disk identity, sector size,
Windows/boot/recovery extents, optional separate allocation source, resize mode,
and staging/final installer extents. They derive final offset with alignment
from the selected source. But this harness supplies neither a validated,
transaction-bound plan nor the actual source/installer ownership and
phase-specific geometry to `verify_windows_geometry`. Its Windows collector
reports only the OS disk and tuples of partition number, offset, size and GPT
type; it does not identify the Windows partition in those tuples or describe
a separate allocation disk. Partition numbers alone can change.

A safe installed-return comparison needs a specified, authenticated binding
between the observed disks and transaction plan; source and protected partition
identities and complete pre/post extents; exact authorized final shrink and
installer extents for the selected allocation and resize mode; and explicit
handling of all other partitions and renumbering. Post-uninstall comparison
must separately verify restored original geometry and absence of owned
artifacts. Although obvious garbage is recognizable, a complete record
format and identity encoding are needed to distinguish all valid markers;
syntax alone cannot authorize a shrink. No broad shrink allowance or inferred
partition selection is safe. No guest, CI, or private media was used.

#### Malformed identical-marker evidence (2026-12-24 18:23 UTC)

The following read-only probe on the unchanged code from
`1f0bf70ad37d06e3ee3b02921407e1c2f9937fa6` printed `(True, [])`:

```text
python -c "from auto_tests.tools.gaslux_vm_guest_seed import verify_windows_geometry; text='GASLUX_DISK_ID=x\nGASLUX_PART_GEOMETRY=garbage\n'; print(verify_windows_geometry(text,text))"
```

The collector formats values from PowerShell properties, while the generic
marker parser accepts nonempty strings and the comparator checks equality.
No typed parser or schema for these serialized markers was found. The plan's
typed partition schema is not a schema for this serialization, and the
existing comparator fixture uses illustrative type strings rather than
establishing a production wire format. In particular, disk unique-ID
delimiters, field encodings, allowed empty values and canonical GPT/MBR
representations are not specified for these markers. Define and validate that
contract before changing this comparator; do not infer shrink authorization
from syntax. This probe is not guest or recovery evidence.

#### Plan binding and workflow availability (2026-12-24 19:21 UTC)

At source `1f0bf70ad37d06e3ee3b02921407e1c2f9937fa6`, the typed plan
contains `disk.windows`, `disk.boot`, `disk.recovery`, optional
`allocation.sourcePartition`, disk identity/sector size, `disk.installer`
extents and `runtime.recoveryRunId`; its validator derives the aligned final
offset. The UEFI transaction separately records `PartitionGuid`,
`PartitionOffset`, `PartitionSize` and, for separate allocation,
`SourceOffset` and `OriginalSourceSize`. Those artifacts are not inputs to
the lifecycle geometry comparator. The plan's partition identity consists
of number, offset and size; it does not inventory GUID/type/geometry for all
other protected OEM and unrelated partitions.

The collector does not emit a Windows-partition selector, an allocation-disk
snapshot, a transaction-owned installer GUID, the plan/ledger or an
authenticated phase-to-plan binding. The state schema identifies the plan by
`planId`, not `recoveryRunId`; the runner's optional ledger parser expects
noncanonical terminal values and permits an absent run ID. Its GitHub run ID
is also not the plan schema's 32-hex recovery ID. Therefore the exact allowed
shrink and restoration cannot be safely bound from the available evidence.
The comparator remains unmodified and **does not fail closed on malformed
identical markers**; the `(True, [])` probe above remains a blocker.

At observation, the lifecycle workflow on main
`e4095d4bcc4238fe0c82618256757f93ed21447c` was `disabled_manually`.
Its scheduled research jobs do not admit `full-installed-lifecycle`; that
job requires main `workflow_dispatch` or a qualifying same-repository
`bot/gaslux-pins-*` PR, then checks out trusted main, not this candidate.
If enabled, such a PR event could run the job with its read-only token; #619
is not a qualifying PR, and its candidate code would not be exercised.
The private environment's branch policy permits main only. The separate active
VM matrix is main-only manual dispatch and provides preflight/boot-probe
evidence, not the six-phase lifecycle. Repository permission metadata showed
`pull: true`, `push: false`; reading the pause variable returned HTTP 403,
so its value was not established. No write request, restricted route, CI run
or guest was attempted. The earlier [exact-head run](https://github.com/LMhdez/gaslux/actions/runs/51466654284)
skipped the full lifecycle.
