# GASLUX-OBSERVER — QEMU host → FD aberto → imagem virtual

## 2026-12-25 10:40 UTC: selector integrated

[#651](https://github.com/LMhdez/gaslux/pull/651) integrated the selector and
real-Git tests in `dev@448d3f3e305505ba515576654ec28e4d38906fb2`. Its eight PR
checks passed, including the [Observer QEMU and offline workflow](https://github.com/LMhdez/gaslux/actions/runs/51771332816);
the tested merge tree matched the integrated tree. Post-integration CI was
still running. This run exercised stopped QEMU, not a guest boot. Docs-only
behavior was tested with Git fixtures; elapsed-time savings and ISO caching
remain unmeasured.

At 10:42 UTC, [post-integration dev contracts](https://github.com/LMhdez/gaslux/actions/runs/51771866361)
passed all three jobs. All 20 PR and push check-runs then reported for the SHA
were successful; this is not global lifecycle acceptance.

## 2026-12-25 UTC: candidate documentation-only gate

At 09:58 UTC, `dev` was `5e981a6e6327ab841dee401161a634a76ae38f80`;
[its Observer detector succeeded and the QEMU call was skipped](https://github.com/LMhdez/gaslux/actions/runs/51766675477).
This unmerged candidate adds a narrow exception to that existing detector:
for push or pull request with a valid ancestor baseline, a nonempty diff
consisting exclusively of `docs/**/*.md` skips the called Observer QEMU job.
Mixed changes retain the existing relevance rules; invalid baselines, Git
errors and ambiguous/empty output require QEMU. Rename detection is disabled
so both sides of a move are considered. The `gaslux-dev-offline` required
check and its fail-closed result verification remain unchanged. Other
path-filtered standalone workflows may still run on documentation changes;
manual and branch-specific triggers are unchanged.

Local selector tests and historical real-Git comparisons cover documentation,
mixed changes and missing baselines; they do not prove GitHub Actions behavior
on this candidate or a guest boot. No lifecycle runner files were changed.
No ISO cache was added: cache size/eviction and cross-run provenance have not
been validated for these multi-gigabyte images. Existing media hash and size
checks remain unchanged. No installer, disk, recovery or release gate changes.

## 2026-12-25 10:31 UTC: actual Git-diff selector coverage

On candidate commit `15af83a1581c933cf37e0df6c85cf18c310d28c8`, the local
diff adds tests using temporary real Git repositories (not mocked
`subprocess.run`) and exercises the selector on both `pull_request` and `push`:
docs-only changes skip; docs plus relevant source require QEMU; docs plus
unrelated files retain the existing relevance skip; docs-only rename/delete
lists both old and new names with `--no-renames` and skips; source-to-doc
rename plus source deletion require QEMU. A valid but disconnected commit,
an unknown 40-hex base, and a malformed base all require QEMU. Existing mocked
error/matrix tests remain. Fixture commits use only
`LMhdez <156089838+LMhdez@users.noreply.github.com>`; GPG signing is disabled
with per-invocation `git -c commit.gpgsign=false` only for `commit` and
`commit-tree` in those temporary repos. Local test repos were created outside
the shared checkout under the session scratch root; the Linux job uses
`RUNNER_TEMP`. The temporary Git directories were removed after the run.
Exact local command:
`python -B -m unittest auto_tests.tests.test_gaslux_dev_offline_selector -v`
— 16 tests passed on Windows. The Git fixtures were temporary and local; they
do not exercise GitHub event payloads or Actions scheduling.

Existing Linux CI path (unchanged): `.github/workflows/gaslux-dev-autonomy-ci.yml`
uses `ubuntu-24.04`, `actions/checkout` with `fetch-depth: 0`, and includes
`auto_tests/tests/test_gaslux_dev_offline_selector.py` in the `gaslux-dev-offline`
pytest list. No run on this locally extended test diff is claimed. No workflow,
selector, or gate implementation was changed here; no PR or push was created.

## 2026-12-24 UTC: local fixture proposal and diagnostic limit

The [post-merge run](https://github.com/LMhdez/gaslux/actions/runs/51611801408/job/159525776544)
at `81b4e86c93fe59ebf4b8e47d70310f96478c92f9` refused after
`readlink("/proc/3276/fd/10")` disappeared; its prior target was not
recorded. The [single diagnostic run](https://github.com/LMhdez/gaslux/actions/runs/51616500013)
at `8a05e3d85b95668fe0e15161062e65f11c28ca9b` observed QMP socket FD 10
churn but did not reproduce the witness-scan refusal or identify the earlier
vanished target. Its observations were non-atomic and changed timing.

The local, unmerged fixture proposal gives the two QMP queries separate
test-owned listeners and retains their client connections until test cleanup.
It still invokes the real QMP acquisition and the unmodified FD witness;
unknown or disappearing FDs remain refusals. Deterministic mock tests are
not Linux/QEMU validation. No guest boot, write authority, or recovery proof
follows, and integration remains halted pending review and required CI.

**Scope: Linux HOST / GitHub-hosted disposable runner only. DENY-ONLY.**
Base: dev at `6439377a6a7f9b336ac9d4894b65745b5a0dc5ff`.
The older [#294](https://github.com/LMhdez/gaslux/pull/294) is intentionally
**not modified**: its stacked experimental base predates integrated
[#319](https://github.com/LMhdez/gaslux/pull/319) and re-importing its files
would duplicate the HOST/FD and ProcessSeal modules already in dev.

## Exact measured scope

`qemu_local_disk_witness.py` imports **integrated** ProcessSeal,
`process_seal`, `borrowed_readonly_proc_fd` and
`query_qemu_block_readonly`, without importing the #259 state machine.
It **never launches QEMU**; only the test supervisor starts a disposable,
QEMU configured with `-S`, `-nodefaults`, `-display none`, `-nic none`,
`readonly=on` and TCG. Linux /proc exposes the actual opened disk FD.
The test does not measure QMP `query-status` or guest message counts.
`pidfd_open` is held for both samples to guard against PID replacement.
A QMP Unix socket is accepted only when kernel SO_PEERCRED matches that
same QEMU PID and UID. The read-only allowlist remains the pre-existing
`qmp_capabilities`/`query-block`; the QMP reply fields themselves remain
`CLAIMED` and never authenticate VM identity.

The same regular-file dev/inode/size/mtime/ctime and original remote FD
`O_RDONLY` flags must survive both measurements; multiple candidate disk
FDs refuse. The pathname is workspace-owned and has no symlink/hardlink;
QEMU PID/start ticks/argv hash/executable inode are compared to externally
supplied supervisor pins. Those pins are **not independently attested**.
The module reports `localQemuReadonlyDiskFdOpenProven=true` only for the
specific local sample; the actual host Linux QEMU process demonstrably has
the pinned file open read-only. `qemuBackendToFdBindingIndependentlyProven`
stays **false**, since QMP strings and host procfs alone cannot independently
show how the QEMU block graph maps internals to exactly that FD.

## RAW/GPT/QCOW2 test evidence

The CI checks out exact [#267](https://github.com/LMhdez/gaslux/pull/267)
`0be04192acd542646a5b6cd952e01620379edf5d` for its original
`make_raw`, `make_qcow`, `verify_chain` and `host_snapshot` helpers. It
also checks out canonical [#286](https://github.com/LMhdez/gaslux/pull/286)
`9aed36cfdb8c09a461dc38811c326c54180273de` and uses that original
`libertix_disk_identity_gate` (no copied GPT parser).

A synthetic 64 MiB regular-file GPT disk is created exclusively under
the owned disposable workspace (mode 0700); its GPT/PARTUUID CRC and
geometry are read by #286 from real bytes. When QCOW2 is used, #267 checks
the actual two-level backing graph and local hashes; its read-only
`qemu-img convert` builds a separate disposable effective RAW snapshot
checked by #286. The module never treats a QCOW2 host header or the backing
RAW as a demonstrated **guest** GPT. A changed backing path/format, changed
inode or diverged PARTUUID is a refusal, not guest attestation.

CI attacks the real QEMU process with divergent seals and disk geometry,
wrong basename-equivalent disk and concurrent QEMU, cross-VM QMP socket,
abandoned PID/FD, media pathname inode swap, forged and truncated synthetic
QMP responses, wrong backing, replay within the witness, and failed cleanup.
The supervisor checks pidfd termination and process reaping. Guest execution
and message counts are not independently measured. QEMU and qemu-img access
only test-owned regular files.
No physical disk, Windows ESP/BCD/WinRE/NVRAM, QGA, guest shell, installer,
network guest interface, or real write target is accessed.

## Trust-root guest: remaining blockers (do NOT infer from successful CI)

- A separately rooted, signed issuer/supervisor must authenticate the QEMU
  instance, launch executable, command line, backend configuration and
  private disk FD while preventing transient ABA and later substitution.
- A protected, authenticated host↔guest transport with fresh challenges
  must prove delivery to the **intended guest**, not a local host proxy.
- A pinned collector binary and execution identity inside that guest must
  be measured independently; the Anaconda D-Bus unique owner, PID, start
  ticks, executable/package and method whitelist must be rechecked.
- Persistent external single-use ledger, privilege separation,
  independent approval, controlled recovery, updates and boot proof remain
  absent. QMP names, host PID, UUID, self-signed JSON and same-run HMAC are
  not sufficient trust roots.

Successful local witness classification:
`status=BLOCKED_TRUST_ROOT`;
`guestChannelAuthenticated=false`,
`diskWriteAuthorized=false`,
`productionInstallationAuthorized=false`,
`rollbackProven=false`,
`stable=false`,
`externallyAttested=false`,
`freshnessAuthenticated=false`,
`replayProtected=false`.

The GitHub Actions CI is **not** an operational permit. Do not merge
before diff-scoped independent Safety review and Integrator reconciliation.

## 22 November 2026 — QEMU-owned virtio-serial HOST socket; guest provenance negative

[PR #325](https://github.com/LMhdez/gaslux/pull/325) was merged at
`8e68a475d6397ba8fef2e0f9f83758545e202a5f`; its 19 real
QEMU adversarial tests prove a local QEMU process has a read-only FD for
a specific disposable RAW/QCOW2 host file. They do **not** prove a guest
collector. The #294 and #321 historical branches remain closed, #259
is not imported.

The next **test-only** experiment reuses that supervisor, #319
`host_fd_boundary.py` and `guest_transport_peer_boundary.py`. QEMU starts
with an additional private host AF_UNIX socket configured as a
`virtserialport` chardev and the launch argument `-S`. The host
connects, and the kernel `SO_PEERCRED` of that socket identifies the
QEMU **host process**, never a guest process. The independent QEMU
disk-FD witness and local peer witness can therefore both pass while
`guestChannelAuthenticated=false`.

This is a negative counterexample to treating a QEMU-owned socket as
guest provenance. Guest execution, collector activity and message counts
are not measured; no guest observation is authenticated.
The second sample and in-memory same-witness replay check cannot
authenticate older data; another witness may re-observe the same
claimed session and report only local kernel identity. This is
explicitly **not** durable replay protection.

The same disposable GitHub Actions workflow now tests a missing
guest endpoint, a fake host-side socket, an interrupted endpoint,
a different concurrent QEMU, altered collector/transaction/provenance
claims, injected authorization flags, and attempted replay. All
guest and writer verdicts remain negative. The host-only JSON
manifest and SHA-256 are **untrusted runner-generated diagnostics**,
not an external signature or attestation. The manifest labels
`hostAssertedGuestBooted=false` and `hostAssertedGuestObservationsReceived=0`
as host assertions, not measurements.

Required next trust boundary remains a protected host-to-guest
provenance protocol with independently delivered/verified collector
and guest execution identity, a protected persistent challenge
ledger and independent policy approval; attaching virtio-serial
hardware or querying QMP is not enough.

No QGA, SSH, guest commands, installer, partition operations, or
Windows/physical disk writes were added by this experiment.

### Historical runner record (2026-11-22, 14:02 UTC)

The historical [GitHub Action #45030470016](https://github.com/LMhdez/gaslux/actions/runs/45030470016) finished **SUCCESS** on source HEAD `131f330691b299679a46461616b5e7fa115de882`: 28 real QEMU / Guest Peer tests plus 57 inherited Observer tests, **85/85 PASS**, Ruff, format, compileall and pinned #267/#286 source checks. Both the QEMU disk-FD and local SO_PEERCRED paths ran; the chardev peer was QEMU PID 3293 and had a host socket descriptor. QEMU was reaped. That run does not establish guest execution state or message counts and **does not validate the current local candidate**, which uses dev `40436377e11b5f5f6cc436e774319204e26bf88f`.

[Artifact #14757198793](https://github.com/LMhdez/gaslux/actions/runs/45030470016/artifacts/14757198793) was reported to contain the bounded `manifest.json` and local `manifest.sha256`, SHA-256-checked by CI before upload. Its reported ZIP digest was `7f4a4098961b442e95c32637653b9fdb243a7f471b164f20881833c5337ab3b4`; neither the ZIP digest nor the self-hashed manifest provides independent attestation. The artifact API returned 404 on 24 December 2026, so its current availability and contents could not be independently checked. Its original `guestBooted=false` and `guestObservationsReceived=0` fields were hardcoded host assertions, not measured evidence. It also recorded `guestChannelAuthenticated=false`, `collectorAuthenticated=false`, `replayProtected=false`, `diskWriteAuthorized=false`, `rollbackProven=false` and `stable=false`; these host-produced denial fields do not independently authenticate a guest or authorize writes.

PR #331's later source commit `412cca6e28d5268b10b30c3da3fd8b6e24d31a84` added this historical run and artifact record and the evidence-index workflow triggers. The run itself was on `131f330691b299679a46461616b5e7fa115de882`, not on that later commit or this local candidate.

The real host endpoint is a **negative control**: authenticating its Linux host peer by SO_PEERCRED and the image's QEMU host FD is **not** a guest collector observation. A host process could otherwise impersonate guest origin. Operational installation, replay authorization and Windows recovery remain blocked. Independently Safety-review the new differential before any integration.

### PR #624 offline-selector correction (2026-12-24 UTC)

At #624 head `8abc6456f8e4433a17e87fb9f44955b1a1ecddc7`, the dedicated [Observer QEMU job](https://github.com/LMhdez/gaslux/actions/runs/51592672239/job/159461626002) and the separate [canonical](https://github.com/LMhdez/gaslux/actions/runs/51592672335/job/159461626927) and [shared-destination](https://github.com/LMhdez/gaslux/actions/runs/51592672131/job/159461625598) QEMU jobs passed. The [offline job](https://github.com/LMhdez/gaslux/actions/runs/51592672223/job/159461625866) failed with 803 passed and 25 setup errors because changed-test discovery selected the real-QEMU suite without its pinned Safety environment.

The local correction excludes three pinned-environment suites (Observer, authenticated destination and sparse 128-GiB destination) from both offline discovery routes and runs all three in the dedicated QEMU workflow. A full-history detector calls that workflow for relevant changes and unknown or untrusted baselines; the required offline job always runs and accepts only a successful detector followed by either an irrelevant-change skip or a relevant-change QEMU success. Detector failures, missing outputs, failed QEMU and unexpected skips are refused. Direct Observer workflow runs remain on the two historical test branches; dev PR/push use the reusable workflow to avoid duplicate Observer jobs. Other independently scoped QEMU workflows remain unchanged. The active dev rules observed on 2026-12-24 require `gaslux-dev-offline`, but do **not** independently require the Observer QEMU check; making that separate status an independent merge gate needs a ruleset decision. At that earlier observation the correction was uncommitted and the historical successes above did not validate it.

**Later observation, 24 December 2026 UTC:** [#625](https://github.com/LMhdez/gaslux/pull/625), head `707f990bae9af7836f30c00cba26ff3d9d6e3b1a`, published the correction. Its first QEMU attempt failed closed; the [second QEMU attempt](https://github.com/LMhdez/gaslux/actions/runs/51595944116/job/159474649506) and [downstream offline gate](https://github.com/LMhdez/gaslux/actions/runs/51595944116/job/159475557264) passed. This does not validate the later grouped composition, including its selector reconciliation and QEMU cleanup change; Linux/QEMU and offline CI for that composition remain required.

Inspection of the three suites found one repository data input: the Observer workflow YAML, already covered by change detection. Their checkpoint/manifest JSON, RAW/QCOW2 and sockets are generated in disposable runner workspaces; `/proc` and QEMU tools are host runtime inputs. Safety fixtures and GPT readers come from the workflow's immutable pinned checkouts, not mutable repository fixture files. No repository JSON fixture or schema read was identified in these three suites; `schemas` remains conservatively covered.
