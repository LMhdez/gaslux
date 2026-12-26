# Observer core recovery — 2026-12-25 UTC

Static, offline modules recovered for `dev` from draft PR
[#259](https://github.com/LMhdez/gaslux/pull/259) head `e9055bf6e9d8`
(`integration/observer-base-8347bdd`). No lab workflow, guest, disk or
credential is part of this recovery.

## Layer 1 — models, locators, state machine

| Module | Source | Role |
| --- | --- | --- |
| `auto_tests/installer_observer/models.py` | #259 | Typed map, transition, observation and ISO-identity records. |
| `auto_tests/installer_observer/locators.py` | #259 | Single-target resolution on an authenticated frame, with refuse-on-ambiguity. |
| `auto_tests/installer_observer/state_machine.py` | #259 | `LabAuthority`, `SafetyPolicy.authorize()` and one guarded input per reviewed edge. |
| `auto_tests/tests/test_observer_core_contracts.py` | new | Offline negative contracts; no QEMU, guest or disk. |

`models` and `locators` reuse the existing `dev` modules `evidence.py` and
`screenshot.py`; `state_machine` uses only those three modules. The only edits
to the recovered files are line wrapping for the repository ruff limit.

`screenshot.py` keeps its public API and now imports Pillow inside `decode()`
instead of at module import. Pillow stays an optional dev dependency, so the
minimal offline job can import the core modules and run the new tests without
it. The tests use in-memory frame stubs and never decode a real PNG.

## What this does not prove

These tests are static and synthetic. They do not show that an installer screen
was observed, that a click reached a guest, or that any Linux or Windows state
changed. `SafetyPolicy` requires a disposable synthetic COW, no physical disk,
a matching map digest and a reviewed `Next` edge; that contract is enforced in
unit tests only.

## Still missing on `dev`

`lab_identity`, `controller_lease` and their tests are the next layer. They
depend on this layer. The remaining observer modules (`schema`, `transport_vnc`,
`q4os`, `replay`, `quote_binding`, `guest_attestation`, `remote_verifier`,
`fd_audit`, `gpt_readonly_producer`, `isolation_host`, `endpoint_gates`,
`durable_quote_replay`, `lab_probe`, `qemu_surface`, `swtpm_probe`, `cli`) stay
in the draft PRs until they are recovered in small, reviewed blocks.
