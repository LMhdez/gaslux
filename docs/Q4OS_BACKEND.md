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

## Historical no-writer extraction (2026-12-24 UTC)

This local, incomplete extraction is based on `dev`
`196ac018a721fb1b8d2cec591c30e6ac7bf096c5`. It does not merge or supersede
the historical PRs below. Their source histories remain on their original
branches; recording these heads is not evidence that their unique changes
were integrated or independently approved.

| PR | Observed source head | Scope not integrated here |
| --- | --- | --- |
| [#231](https://github.com/LMhdez/gaslux/pull/231) | `304af7519b7851cfd92626ca846e9d64c679eda1` | QEMU/guest-input and OVMF diagnostics beyond the pure serial classifier |
| [#266](https://github.com/LMhdez/gaslux/pull/266) | `24eb143e7e0fcca2f9ae792bc3afa74d3814895f` | Windows image boundary, preflights, schemas and workflows |
| [#299](https://github.com/LMhdez/gaslux/pull/299) | `4ea4c363ea2de4fd9d2cc8d4e1a82604eb5cef18` | QMP supervisor and process diagnostics |
| [#318](https://github.com/LMhdez/gaslux/pull/318) | `f6a446b2c3e4ec05cefdc2d084a3024464ca912e` | QMP supervision and QEMU/FD lab |
| [#338](https://github.com/LMhdez/gaslux/pull/338) | `72018d795ce9aeec5f2918a888c12bec542fd2c9` | Boundary tests and FD lab beyond the pure metadata check |
| [#345](https://github.com/LMhdez/gaslux/pull/345) | `ad1e3fee3b7b20b765daa89b525fff806e5b5a08` | Native-live readiness |
| [#351](https://github.com/LMhdez/gaslux/pull/351) | `be3bda9eda2598cff8943af48580112e5922cd7e` | ISO provenance |

#231 is independent; #266 → #299 → #318 → #338 → #345 → #351 is
the observed PR base chain. #266 itself has earlier dependencies not
reconstructed here. The separate draft [#628](https://github.com/LMhdez/gaslux/pull/628)
contains a different, unmerged provenance candidate; it is not included
or assumed integrated here. In particular, the
[#351 pathname/mount-binding finding](https://github.com/LMhdez/gaslux/pull/351#issuecomment-8033066509)
remains: pathname checks do not prove the independently mounted inode.
The separate diagnostic's private-runner assumption is not proof of
mount identity or protection from same-UID mutation.

#266's
[`assets/live/gaslux_q4os_safety_adapter.py`](https://github.com/LMhdez/gaslux/blob/24eb143e7e0fcca2f9ae792bc3afa74d3814895f/assets/live/gaslux_q4os_safety_adapter.py)
is copied unchanged into `auto_tests/tools/gaslux_q4os_safety_adapter.py`;
its [synthetic tests](https://github.com/LMhdez/gaslux/blob/24eb143e7e0fcca2f9ae792bc3afa74d3814895f/auto_tests/tests/test_q4os_safety_adapter.py)
are copied with only the import path adjusted. This location is test tooling,
not a production integration. Returned decisions always refuse; fields such
as `writerPresent` are diagnostic claims, not a system-wide writer audit.
The caller supplies `safety_compare`: an arbitrary callback can have side
effects or raise an uncaught exception. The synthetic tests use a mock
comparator and do not execute or authenticate Safety #265/#267, inspect
media, or establish that a real installer would enforce the result.
Projection alone does not authenticate disk identity, ownership, geometry
or a transaction. No installer, writer, guest input or catalogue entry is
enabled by this extraction.

Two additional test-only contracts have been extracted without their
operational dependencies:

- The serial-string classifier and five synthetic cases from
  [#231's OVMF helper](https://github.com/LMhdez/gaslux/blob/304af7519b7851cfd92626ca846e9d64c679eda1/auto_tests/tools/gaslux_q4os_win10_ovmf_dvd_input.py)
  are in `auto_tests/tools/q4os_historical_serial_contract.py` and its
  corresponding `test_q4os_historical_serial_contract.py`. A `prompt`
  result describes supplied bytes, not their origin, a boot or permission
  to send a key. The QMP transport and input helper are not included.
- The six synthetic geometry cases and dictionary check from
  [#338's FD lab](https://github.com/LMhdez/gaslux/blob/72018d795ce9aeec5f2918a888c12bec542fd2c9/auto_tests/tools/q4os_qemu_fd_compat_lab.py)
  are in `auto_tests/tools/q4os_historical_qcow2_contract.py` and its
  corresponding `test_q4os_historical_qcow2_contract.py`. Passing checks
  only the supplied fields; it does not inspect a real image, authenticate
  its identity, prove the absence of backing or external data, or grant QEMU
  or disk authority. The FD lab, supervisor and run-lab tests are not included.

The function bodies were extracted with documentation adjusted to bound
their claims; surrounding operational modules and workflows were not copied.
Neither contract is connected to runtime or production dispatch.
The remaining #299 work is coupled to QMP/process supervision; the other
#338 tests depend on that supervisor and the operational FD lab. #345's
readiness files are already in the separate, unmerged #628 candidate.
They were not duplicated or treated as integrated here.

Safety's [#299 review](https://github.com/LMhdez/gaslux/pull/299#issuecomment-7078059250)
requested changes at its observed head: the legacy QMP path lacked peer
authentication, an injected process factory could reach spawn with the FD
gate false, and a legacy CLI could emit arbitrary exception text. The last
was reproduced synthetically, not shown to be reachable from normal QMP.
Safety's [#318 review](https://github.com/LMhdez/gaslux/pull/318#issuecomment-7078921738)
marked the QMP and error-output issues resolved offline at
`f8b6313f087af40e5df9db988add4b9fd041c192`, but requested changes for
`R-02-CLEANUP-01`, concerning the identity of the process signalled during
cleanup. The author later
[reported a fix](https://github.com/LMhdez/gaslux/pull/318#issuecomment-7080249734).
That report is not an independent Safety re-review of the current head.
These unresolved review gates and all omitted source changes require their
own reconciliation before any consolidation or closure claim. The #318
supervisor and its remediation tests were not imported or executed here:
the cleanup test exercises Linux pidfds and signalling, and the supervisor
depends on operational QMP modules. The Windows host cannot validate that
Linux kernel boundary. No new #318 fix or resolution is claimed.

On Windows/Python 3.15, 39 mock-only cases passed: 28 adapter, five serial
and six metadata. `python -m ruff check --no-cache` and `python -m ruff
format --check --no-cache` passed for all six extracted Python files. These
checks require pytest and Ruff, respectively.

On 2026-12-24 UTC, Linux/Python 3.12.3 ran the same six Python blobs in
[Actions run 51612876660](https://github.com/LMhdez/gaslux/actions/runs/51612876660),
job `contracts`, step `Q4OS synthetic contracts`: **39 passed, zero skipped**.
The isolated snapshot commit was `51e75289748fb0e2654641a5adc2b3f69eac35ca`;
all six test and tool blobs match the candidate tree before this evidence
update, `c00d84ebf6766484d9e793ac790d7f7936892cec`. The complete snapshot trees
were not identical, so this is not full-tree or current-dev integration CI.
The exact command was:

```sh
python3 -m pytest -o addopts= -v -rs -p no:cacheprovider auto_tests/tests/test_q4os_safety_adapter.py auto_tests/tests/test_q4os_historical_serial_contract.py auto_tests/tests/test_q4os_historical_qcow2_contract.py
```

The Safety comparator remained mocked. Neither run exercised the #318 Linux
pidfd suite, real media, mount, QEMU, Windows boot, installation or recovery.
