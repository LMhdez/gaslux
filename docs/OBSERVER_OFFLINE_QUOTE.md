# Offline Observer quote laboratory

Candidate based on `dev@6770d3c34caa96d3dd9820613ecf4c50aaa7e0b0`, extracted
from #259 candidate `c31c9ea162aa1ec65e39bf859596fe360e4c06fa` on
2026-12-25 UTC. It does not import, alter, disable or claim to satisfy the
separate #258 Q4OS crosscheck. Its historical artifacts remain unavailable.

`guest_attestation.py` verifies quote consistency against caller-provided
policy; `swtpm_probe.py` actually consumes it with disposable lab keys and an
ephemeral software TPM. `remote_verifier.py`, the read-only request/response
schemas and its tests are required by the original cross-verifier regression
tests. No production installer or existing dev Observer path consumes them.
The existing swtpm workflow runs both suites, the frozen dependency command and
the probe. It does not start QEMU, access host block devices or send guest input.

The quote and controller signature are separate observations. `NOT_INDEPENDENT`,
guest-attestation-unverified and the existing HOST/FD/QMP boundaries remain
unchanged. Runner-owned keys and policies are not trust anchors; an in-memory
laboratory replay guard is not durable replay protection. These tests do not
prove guest identity, measured boot, input authority, Linux boot or recovery.
The slice requires independent review and is not an integration approval.

The source candidate passed the unrelated broader Observer fixture replay at
[51733919882](https://github.com/LMhdez/gaslux/actions/runs/51733919882);
that result is not a test of this dev-based composition.

On 2026-12-25 05:51 UTC, [run 51734881345](https://github.com/LMhdez/gaslux/actions/runs/51734881345)
passed at candidate `29c85930b240391df4f3c055d3f2b4c9715f9751`: 49
quote/response tests, frozen dependency installation and the disposable swtpm
probe. Its [public laboratory artifact](https://github.com/LMhdez/gaslux/actions/runs/51734881345/artifacts/17828817341)
was available at observation time. The probe reported `NOT_INDEPENDENT`, zero
guest inputs, and refusal of replay and a corrupted signature; this is not
proof of a guest, host/FD binding or a trusted TPM.

On 2026-12-25 UTC, independent review of
`28883603f7f8b1a16752840605e6fc6b3821d34e` identified session identity,
truncated PNG, requirements and workflow trigger gaps. This candidate binds
each session to the pinned controller/collector policy and signed VM,
distribution and QEMU process identity. It checks bounded PNG structure and
decoding using the existing screenshot validator; neither mechanism proves
that a guest claim is true. Both supplied replay guards enforce the binding
atomically. Custom or legacy guards fail closed; an old SQLite replay database
without identity binding is refused and is not silently migrated or deleted.
The requirements files now install the verifier's dependencies, and the
workflow includes relevant `dev` pushes and PRs. These fixes require
independent review.

On 2026-12-25 06:01 UTC, [run 51736151545](https://github.com/LMhdez/gaslux/actions/runs/51736151545)
passed at `cf285845e177716cdff416e0d8e2a8aabc751b04`: 70 quote/response
tests, requirements installation, frozen dependency check, Ruff and the
disposable swtpm probe. This does not validate later changes or prove a
guest, boot, host/FD binding or independent attestation.

Subsequent review identified that the remote frame verifier imposed the
local screenshot validator's 2 MiB limit despite the response envelope
allowing up to 8 MiB. The candidate uses the envelope budget for remote
frames, including base64 and JSON overhead, while retaining the 4096-by-4096
and 8-million-pixel bounds and full PNG validation. Other screenshot consumers
retain their default 2 MiB limit. The request and verifier may impose smaller
envelope budgets. This follow-up has not yet been independently reviewed.

On 2026-12-25 UTC, review identified that the requested response budget
previously counted canonical JSON but not whitespace in the received body.
For byte or text responses, the candidate now enforces the smaller request
and verifier budget on the UTF-8 body before JSON parsing as well as on
canonical JSON. That version still accepted pre-parsed response mappings
without original wire bytes. The request schema is validated before its
budget is used. On 2026-12-25 06:20 UTC,
[run 51738583824](https://github.com/LMhdez/gaslux/actions/runs/51738583824)
passed at `1c94b08308c2c2a520ffb8837f17b7c564a1e6ad`: 102 tests, frozen
dependency check, Ruff and the ephemeral swtpm probe. This does not prove a
guest, boot or independent attestation. The change awaits independent review.

Subsequent review identified that a pre-parsed response mapping could not
prove the original byte count or reveal duplicate JSON keys, yet received the
same verified status. The candidate now requires the original response bytes
or UTF-8 text and rejects mappings and other non-wire response types before
consuming replay state. Callers must forward the original body without
parsing and reserializing it; its provenance cannot be inferred from its type.
The locally supplied request can still be a mapping;
this is not a guarantee about an independently received request's wire form.
This is a breaking response API change; the offline test consumers were
adapted, and there is no production consumer in this slice. This follow-up
awaits independent review.

On 2026-12-25 06:26 UTC, [run 51739321317](https://github.com/LMhdez/gaslux/actions/runs/51739321317)
passed at `c1e92ccd99dd43fad963f379aa4ded671af33360`: 112 tests, frozen
dependency check, Ruff and the ephemeral swtpm probe. This does not establish
wire provenance, guest identity, boot or independent attestation.

On 2026-12-25 UTC, the follow-up passed 91 quote, response and screenshot
tests locally under Linux WSL (Python 3.12.16, pytest 9.2.0, cryptography
50.0.2, Pillow 12.3.0). The command was
`python -m pytest -s -q --basetemp "$PWD/.fix-work/linux-pytest" auto_tests/tests/test_observer_guest_attestation.py auto_tests/tests/test_observer_remote_verifier.py auto_tests/tests/test_observer_screenshot_dev_integration.py`.
This was not GitHub Actions CI and did not run the swtpm probe.

On 2026-12-25 06:14 UTC, [run 51737833208](https://github.com/LMhdez/gaslux/actions/runs/51737833208)
passed at `5346a86a183f19ecdc1d6162181a811dc71e5a76`: 91 tests, frozen
dependency check, Ruff and the ephemeral swtpm probe. The probe does not
prove guest identity, Linux boot or independent attestation. The follow-up
still requires independent review.
