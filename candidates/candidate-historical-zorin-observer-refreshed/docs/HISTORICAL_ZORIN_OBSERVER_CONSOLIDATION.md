# Historical Zorin and Observer deny-only consolidation

This is a local candidate based on dev `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`.
It does not incorporate the historical branch ancestry or change production
runtime. All cited historical CI, reviews, archives and source observations
belong to their original revisions, not to this candidate. This document does
not approve merging, closing a PR, a guest operation or a storage write.

## Source heads and disposition

The following heads were observed open when this candidate was prepared.
Dependencies are original PR bases, not merge claims:

| PR | Observed head | Historical base | Candidate disposition |
|---|---|---|---|
| #281 | `a26c0cda741323f0d4457aa662daa85279e726e5` | #277 | Dev retains synthetic FD/TOCTOU and write-set tests and historical audit; no #277/#264 ancestry |
| #328 | `f801d762a285b6a7b65d8f460cb857c1216909cf` | dev | Dev retains the reviewed synthetic observer, schema, documentation and no-writer guards |
| #333 | `421d1c84f832b9196783acaefdd5d74c0bbca803` | #281 | Handoff validator, tests, schema and historical document; pinned identity extracted as a static dependency |
| #339 | `4a6abbdf6aee8b0380359732b4d226fdf4b28525` | #333 | Route-B/precommit denial validator, tests and historical document; no installer invocation |
| #344 | `70f1ff728a872b414a65d645e60c7a7ec6b3f38a` | #339 | Historical source-gap findings and a new bounded archive/map and inode subset, not the original acquisition pipeline |
| #347 | `410c4f8a8dcf6d19a9cd9b638e666a3d5de3ea40` | #344 | Historical first-writer findings, dev's existing static clues and a new inode subset, not a first-writer proof |
| #331 | `412cca6e28d5268b10b30c3da3fd8b6e24d31a84` | dev | Dev retains revised host-peer denial tests, workflow and selector; this candidate adds no QEMU coverage |
| #341 | `587e10a90fd12abaa3111dabc0801fbf3141f0e3` | #331 | New offline parser for the historical `GASLUX_REPORT_V1` frame only |
| #354 | `8c5d48fa5ef57c65a32eb3f4dc8374b2aa1ca3b9` | #331 | New offline parser for `GASLUX-COLLECTOR-LAB-1` frames only |
| #359 | `17a689b3f57216c06690a0fafdf69f9d51771ed9` | #331 | New offline parser for `GCR1` frames only |
| #259 | `e9055bf6e9d83d5c758b69a3a77a8c4a6fd48748` | Observer integration base | Host-only local GPT comparison and explicit refusal of unauthenticated claims |
| #272 | `dd3e7bf26e36499f89701393773df464ce713e4f` | #259 | Host-only GPT comparison; no export freshness or QEMU termination assertion |
| #273 | `a61dabfcf6c546efb1dc741ac72cd5a555abb0fd` | #272 | Existing dev offline one-shot ledger/refusal model retained, not an executable grant |
| #275 | `1a6446b408c78386e720f8d2b1f2063c1d3f7db1` | #273 | Existing dev offline exact-pin/adversarial tests retained; external authorization omitted |
| #292 | `db50e57b4e296033cb732cd4c249a0403df6b02e` | #275 | Existing dev host-FD/QMP fixes and tests retained rather than restoring the historical implementation |

This is not a claim that the PRs are equivalent, superseded or closable:
conversations, unresolved review, branch dependencies, and omitted behavior
still require independent reconciliation.

## Safety and evidence limits

- The Zorin write-set utility is a **read-only observer of private synthetic
  files**, not a disk writer, recovery procedure, Windows rollback proof or
  installation approval. It imports the canonical dev GPT reader. Fixture code
  creates disposable synthetic files; it must never be pointed at real disks.
- The handoff and precommit validators preserve `DENY_NO_WRITER` and reuse
  historical pinned identity constants. Their extracted identity module
  validates map consistency but does not acquire or authenticate an ISO.
- The #344/#347 subset checks a pinned historical archive digest before
  parsing its map and interprets caller-supplied inode metadata offline.
  Dev's existing static scanner separately processes caller-supplied source.
  Digest agreement is **not independent provenance attestation**.
  The original archive could not be retrieved for a positive revalidation;
  ISO mounting, extraction and source acquisition were not imported. Static
  tokens do not prove execution, reachability or the first persistent writer.
- The three collector frame parsers process untrusted claims only. No guest
  boot, launcher, initramfs, guest-origin proof, replay ledger, input authority
  or socket operation is added. #341 takes a payload *after* its historical
  newline-stripping reader; #354/#359 take newline-terminated frame bytes.
  No transport completeness is measured. A valid frame is not attestation.
- The GPT comparison reads only private regular synthetic files and compares
  canonical GPT observations. It does not create an export or authenticate
  freshness, QEMU termination, guest origin, or permission to write.
- The original #259 controller, RFB, TPM and guest-authority paths, and the
  #273/#275 executable trigger/authorization path, are deliberately omitted.
  An unauthenticated external controller cannot authorize writes.
- The revised #331 host-peer tests/workflow and separately developed #625
  selector/gate are already in this dev base; this candidate does not run
  real QEMU. A `REMOTE_FD_DISAPPEARED` investigation has not proven whether
  the cause was QEMU FD churn. No denial check may be weakened to make it pass.
- The historical #292 implementation is not imported over corrected dev
  host-FD behavior. Existing dev tests are not proof for unrun candidate CI.

Independent Safety review, candidate-specific Linux CI and positive archive
revalidation remain outstanding. Historical run IDs and pass counts in the
preserved documents must not be presented as evidence for this tree.

The local WSL Windows-mounted filesystem reported different `lstat` and `fstat`
change times immediately after opening the same synthetic receipt. Consequently
the strict write-set observer refused its positive fixture with `E_SOURCE_RACE`;
this was not relaxed. Its full success and adversarial suites require a suitable
native Linux filesystem and remain unvalidated for this candidate.
