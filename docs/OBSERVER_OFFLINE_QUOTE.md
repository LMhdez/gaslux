# Offline Observer swtpm laboratory

This CI-only slice is based on `dev@6770d3c34caa96d3dd9820613ecf4c50aaa7e0b0`
and extracts the quote laboratory from candidate
`4492e3cfd11cff7eace6e760a4b53a312aa90486` on 2026-12-25 UTC. The source
branch and its history remain intact. The slice excludes the unconsumed
remote response verifier, its protocol schemas and its two cross-verifier
tests; those tests remain in the source branch. It does not import, alter,
disable or satisfy the separate #258 Q4OS crosscheck.

The workflow actually runs `swtpm_probe.py`, which obtains a quote from an
ephemeral software TPM and consumes `guest_attestation.py` to check quote
consistency, challenge binding, PCR digest, replay and a corrupted signature.
The runner creates the keys and policy, so the result is `NOT_INDEPENDENT`.
The replay guard is process-local, not durable. No production installer or
Observer path consumes this laboratory, and it does not start QEMU, access
host block devices, or send guest input. No HOST/FD/QMP authority changes.
It proves neither guest identity nor measured boot, VM binding, Linux boot,
independent attestation, recovery or installer safety.

The larger source candidate passed
[run 51739321317](https://github.com/LMhdez/gaslux/actions/runs/51739321317)
at `c1e92ccd99dd43fad963f379aa4ded671af33360` on 2026-12-25 06:26 UTC,
including the ephemeral swtpm probe. That was **not** a test of this extracted
slice.

On 2026-12-25 06:31 UTC,
[run 51740079807](https://github.com/LMhdez/gaslux/actions/runs/51740079807)
passed at `b153b128e70ebd3cd661796968849180feda1dab`: 26 tests, Ruff and the
ephemeral swtpm probe. The probe reported `NOT_INDEPENDENT`, replay refusal
and corrupted-signature refusal. At that point independent review was pending.

On 2026-12-25 06:33 UTC,
[run 51740255900](https://github.com/LMhdez/gaslux/actions/runs/51740255900)
passed at `25445cb97008caee4a9637eebd055eb636528e4f`: 26 tests, Ruff and the
ephemeral swtpm probe. Independent review communicated in this session found
no findings within its assessed scope and confirmed that consumption is
limited to the probe; it is not a formal GitHub approval. This laboratory
does not establish guest identity, boot, independent attestation, production
input authority or any HOST/FD/QMP trust extension.
