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

The private controller tree is pinned to HEAD 5d737ce4e4b02be377ed38b5bab1b3326e6fdde1
(tree 2ebf402ea7adbe091698457b8856402db090b6af), the revised #26 validation candidate. Fetch uses read-only Git, no persisted credentials,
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
