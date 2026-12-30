# Shared safety: partial local consolidation, 2026-12-24 UTC

This isolated candidate starts from `dev` commit
`196ac018a721fb1b8d2cec591c30e6ac7bf096c5`. It is **incomplete** and is not
an integration, approval, or supersession of any historical PR.

## Selected offline changes

- [#289](https://github.com/LMhdez/gaslux/pull/289), head
  `e1618388cc996eb83c17cafbb7b0869837ff1af3`: the offline crosscheck,
  adversarial tests and dossier are imported. Its `True` result is only
  agreement among caller-supplied records; it is not source authentication,
  freshness, independent collection, or permission to write. The tool refuses
  MBR and platforms without its POSIX pinning prerequisites. Its historic
  POSIX file tests have not been executed in this Windows environment.
- [#267](https://github.com/LMhdez/gaslux/pull/267), head
  `0be04192acd542646a5b6cd952e01620379edf5d`: only the experimental
  no-writer transaction/snapshot gate and its offline tests are imported,
  against the current `dev` GPT identity module. Its caller supplies keys,
  plan and snapshots; MAC agreement is not proof of guest origin, trusted
  measurement, plan signature, freshness, or device ownership. The gate
  returns `ACCEPT_NO_WRITER` only, and must never be connected to a writer.
  The provenance schema, Observer bridge, host/guest harnesses and their
  separate dependencies are **not** consolidated or reviewed here.

On Windows, 32 offline tests passed with a dummy `fcntl` import shim; these
tests do not exercise POSIX file or device operations. A separate collection
including the 15 POSIX hardening tests exited nonzero because all 15 were
skipped and the repository forbids incomplete outcomes. A Linux run remains
required; neither the shim nor the skipped tests prove descriptor safety.

## Explicitly outstanding

- [#217](https://github.com/LMhdez/gaslux/pull/217), head
  `b46e375b12940bfb525068895f279b78b6908cd4`: COM1/HMP changes depend on
  a historical Windows laboratory absent from this baseline. They are not
  ported or validated here; guest boot is not inferred.
- [#261](https://github.com/LMhdez/gaslux/pull/261), head
  `b98946b57283ab1d4ddc1ad1c03f5b871ae04e1a`: the offline NTFS guard was
  integrated by [#308](https://github.com/LMhdez/gaslux/pull/308), but its
  exclusive privileged loopback lab is not included or run. It requires a
  separate bounded, device-safe review.
- [#269](https://github.com/LMhdez/gaslux/pull/269), head
  `dbc0ff99a6c63366c63763eac822fdb5900ca427`: the historical witness uses
  a separate distribution/QEMU laboratory and an older #267 parent. It is
  not copied or run; no guest provenance is asserted.
- [#342](https://github.com/LMhdez/gaslux/pull/342), head
  `986ccf6d5ee11427e969022f6b8b5d5f48ec16c3`: [#356](https://github.com/LMhdez/gaslux/pull/356)
  integrated a canonical deny-only composition and replays the old suite from
  an immutable checkout, but does not provide the old metadata API's identical
  return behavior. The remaining differential has not been resolved here.

No disk device, guest, privileged loopback, VM, branch reference, PR or closure
is touched by this candidate. No production writer, guest-command authority,
rollback proof, or release authority is granted.
