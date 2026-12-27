# Guest collector origin lab - run #22 evidence snapshot

Permanent copy of the small evidence artifact from PR #359. The GitHub Actions
artifact expires on 2027-01-03. This committed copy does not expire.

## Provenance

- Repo: LMhdez/gaslux
- PR: #359 (Draft, base dev)
- Branch under review: test/observer-real-guest-collector-20261122
- Exact HEAD under review: 7ec5d0a8514eb5e24c1df23c42400ebc2a62938b
- Workflow run: #22, id 52129516910, conclusion success, steps 1-12
- Job: real-linux-guest-collector (161192795924)
- Artifact: gaslux-guest-collector-origin-diagnostic-only, id 17983927274, 1205 bytes
- Artifact ZIP SHA-256 (GitHub digest): cb59c530a8d2c2986c16769e8db4fef5a96653dfb0b1da87fd1c522b43bbdab3
- Copy taken: 2026-12-27 UTC
- Fixed snapshot: commit 339b865851cb2b6db42eee0b25718a922fdbb644, https://github.com/LMhdez/gaslux/tree/339b865851cb2b6db42eee0b25718a922fdbb644/docs/evidence/observer-guest-collector-run22

This snapshot is for evidence only. It is not the PR head and it changes nothing
in the PR tree or its CI result.

## Files

- [manifest.json](https://github.com/LMhdez/gaslux/blob/339b865851cb2b6db42eee0b25718a922fdbb644/docs/evidence/observer-guest-collector-run22/manifest.json) (1564 bytes), SHA-256 250e5bd505e5ca65c26b9c5b53ada1ec75cc955dcb9f890484a8e22d9c538ad1
- [manifest.sha256](https://github.com/LMhdez/gaslux/blob/339b865851cb2b6db42eee0b25718a922fdbb644/docs/evidence/observer-guest-collector-run22/manifest.sha256), same digest, as produced by the workflow

The manifest is a byte-for-byte copy of the artifact manifest. It is not signed
and not independently attested. Same-runner evidence only.

## How to verify

    sha256sum -c manifest.sha256   # must print: manifest.json: OK
    wc -c manifest.json            # must print: 1564

Expected proof fields: guestBooted, guestCollectorExecutedObserved,
guestMessageReceived, hostQemuPeerAuthenticated, replayProtectedWithinLab and
qemuReaped are true. guestOriginIndependentlyAttested, guestChannelAuthenticated,
replayProtectedAgainstCompromisedHost, diskWritesAuthorized,
productionInstallationAuthorized and inputAuthorized are false.
guestOrigin=NOT_ATTESTED, classification=NOT_INDEPENDENT,
safetyAssessment=DIAGNOSTIC_ONLY, status=BLOCKED_TRUST_ROOT.
diskSha256Before equals diskSha256After. observerPeerPid equals qemuPid.

## Scope limits

Diagnostic lab record only. Not independent attestation, not a disk write
authorization, not an OS install, dual boot or rollback proof. Do not merge or
authorize writes from this evidence. GASLUX-SAFETY review is required.
