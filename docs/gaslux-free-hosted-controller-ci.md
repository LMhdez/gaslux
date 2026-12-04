# GASLUX: free hosted controller contract lane

Operator requirement: only free standard GitHub-hosted Actions; no self-hosted
runner, no personal PC and no paid compute. Existing public Integrator workflow
path reused on this disposable verifier branch, without changing production
main/dev, candidate #446 or the consumed lab #53. Private repositories stay private.

Push runs eight offline adapter cases and an actual network/credential/host
isolation fixture on ubuntu-24.04. It cannot reach the private job. No private
source or secret is checked in, no artifacts are uploaded, no review/status/merge
route exists, and no existing required check is claimed.

The separate private job is staged, not enabled: it needs independent review of
the exact public verifier and private source, a newly authorized run number,
and a protected environment gaslux-private-contract-readonly with deployment
policy restricted to this exact branch and independently reviewed access.
Do not place its secret at repository level or share a production App key.
The existing wildcard confinement allows administrator bypass: branch restrictions
alone do not prove immutability; the operator must verify the exact ref and
approval before setting the pins and remove the secret/pins after the run.

Provision only a dedicated short-lived fine-grained GitHub credential, restricted
to LMhdez/gaslux-safety-control Contents read (Metadata read implicit), no
review/status/actions/contents write, no production or ledger access.
The credential must be created/verified by the account owner; the code cannot
prove PAT scopes from the string. No new GitHub App. Do not copy production keys.
Set environment secret GASLUX_PRIVATE_CONTRACT_READ_TOKEN and reviewed pins
GASLUX_FREE_HOSTED_PRIVATE_REVIEWED_SHA, GASLUX_FREE_HOSTED_PRIVATE_REVIEWED_RUN,
GASLUX_FREE_HOSTED_PRIVATE_CONTROLLER_SHA (exact values after review); the first
two must be repository variables for job admission, third may be protected
environment variable. No pins exist by default. Dispatch the existing Integrator
path at this exact verifier ref with matching inputs only after review.

The private controller tree is pinned to HEAD 6310fbde60097be573664d18a2db8c07370582e5
(tree 3204668bcb7358193bceb4450fa8da9f7458f01f), the revised #26 validation candidate. Fetch uses read-only Git, no persisted credentials,
then exports bounded regular files from verified tree. Sandbox denies network,
host workspace, tokens and source writes; only test count/pass is reported.
Never upload raw private logs/source. The private code is still trusted reviewed
code, not arbitrary candidates. The synthetic fixture is not a private test pass.
This lane does not prove root/systemd/SSH independent observer operation,
native private repository CI, private status origin or cross-repository merge
authority. Do not change required checks or transfer privileged credentials on
the strength of this probe; a public check cannot satisfy native private CI
by itself. The public runner is not an independent production observer.

## Revised contract validation
The previous #1875 authorization is consumed. This revision requires fresh exact-SHA review and a new one-shot run authorization. The private suite must report at least 440 successful test executions; the isolated runner has no operational authority. The historical #1905 readback is preserved in Git history. Do not revive its GET-only workflow or the old private test pins. No paid private dispatch.

## Numeric failure diagnosis (proposed, fresh review required)
Run #1927 fetched the exact pinned tree, then failed the private offline
gate; private output was suppressed as designed and no artifacts were
published. The consumed authorization cannot be reused. This revision
does not change the pinned controller tree or the minimum 440 requirement.
It adds a bounded fixed-schema numeric result: discovered/started count,
failure/error/skip/expected-failure/unexpected-success counts and at most
32 unique sorted discovery ordinals per failure category (0 means setup
or other error outside a discovered case). No test identifiers, paths,
messages, tracebacks, private code, environment or raw logs are emitted.
An invalid result, timeout or abnormal sandbox exit remains a generic
denial. A valid failing result remains a failed job; it is not acceptance.
The numeric ordinals can be mapped to the pinned source privately by an
authorized maintainer; the mapping must not be published. This is a new
limited disclosure requiring independent review before another private
dispatch. The public push tests success and failure with inert fixtures.
The previous authorization is exhausted; no automatic retry.

## Post-diagnostic revision
After #1961 (440 discovered/executed, 2 failures and 1 error, no skips
or artifacts), the previous one-shot authorization is consumed. The
private tree pins now point to the targeted policy-binding correction
and regression tests. Final acceptance requires all discovered tests
actually executed, no failures/errors/unexpected successes, no skipped
or expected failures, and at least 440 successes. Numeric diagnostic
limits and private source/network/credential isolation remain unchanged.
A fresh exact-tree Safety review and new dispatch authorization are
required. Do not retry #1961.

## Public authority affected-contract revision
The prior #1972 full baseline (441/441) is accepted for its previous exact tree. This revision separately validates only the affected suite on the new pinned tree, with exactly 137 discovered and successful cases, no skip, expected failure, failure, error, unexpected success or artifact. It does not claim another full-suite certification. Public inert sandbox remains unchanged. Fresh independent review and single read-only authorization required; no dispatch or operational authority granted.
