# Separate development from production authority

The existing global pause prevented even no-write work. This change splits
**isolated development execution** from **publication/merge authorization**.
No new scheduler, workflow or credential. No rule change. No physical-disk
or stable-release authorization.

## Controls (staged, not enabled by this PR)
- Existing GASLUX_AUTONOMY_PAUSED=true continues to block all existing writers,
  including Draft publication, issue creation, readiness, dev merges and role
  statuses. Never set it to false in a job to simulate permission.
- GASLUX_DEVELOPMENT_ENABLED=true may explicitly admit read-only jobs while the
  legacy pause is true AND GASLUX_PRODUCTION_MERGE_ENABLED=false. Absent or
  invalid opt-in denies the paused lane. Explicit false stops development.
- To stop all work set development enabled=false, legacy pause=true, production
  merge=false, and cancel running jobs. The old pause still stops writes.
- Trusted main schedule/dispatch only for runtime; candidate PR CI remains
  read-only. Same Factory, CLOCK, Lifecycle and Integrator read-only select.
  Dynamic dry-run selection uses the opt-in; actual issue creation does not.
  No model code or candidate execution is added to a credential-bearing job.
- Existing one-shot pilot gates and all app/owner/Safety/CI/server rules remain.
  PR #445 is the separate exact tested inference correction; do not change its
  reviewed HEAD or claim its pilot transfers to this branch.

## Remaining real integration boundary
The current target-confinement rule 28200894 excludes main and dev, but allows
updates to other refs only for the two named human actors. Do not impersonate
these actors to certify automated publication. Existing dev ruleset 28107915
requires two independent reviews, strict CI and two source-pinned App statuses.
Existing dev integrator's policy also expects an earlier main/confinement shape.
These are real provider and policy blockers, not just pause flags. Preserve
native guards. A separately reviewed dev-only publication/merge design must
establish permitted candidate-ref creation and strict target confinement,
with independent exact-HEAD reviews and native CI; do not grant broad bypass.
The protected default-branch deployment of this patch itself still requires
normal main admission. No claim that #26 is resolved or the full cycle is live.
The existing PR contracts run a read-only route probe on this exact branch;
it is not a production unpause or model run.

Success metric: verified closed/merged PR with integrated tree in dev, not
workflow success or new Draft count. Historical inventory remains read-only;
no closure solely on ancestry, overlap, or stale evidence.

## Staged dev-only publication
GASLUX_DEV_DRAFT_ENABLED=true is a separate explicit opt-in, not a global
unpause. Factory publication uses only the existing dedicated repository App,
current main/dev, actual-caller non-bypass target policy, and exclusive new
candidate refs. No update of existing candidate refs or fallback credential
in this lane. CLOCK's legacy keyboard publisher stays paused (it creates a
branch then updates it). The dev merge opt-in is separate and not activated.

## Staged dev-only integration
GASLUX_DEV_MERGE_ENABLED=true requires the paused development and Draft lane,
source-pinned App gates, and existing independent review jobs. Existing canonical
candidate verification, exact CI, VM evidence, status receipts, native named
roles and verified squash closure remain mandatory. The target policy recognizes
the migrated main-exclusive rule and non-main/dev update confinement for the
actual caller, without administrative identity inventory. It cannot certify
unrelated hidden actor identities. Existing production/legacy mutation paths
stay paused. Native role enforcement is currently unproven: the dev ruleset has
no required reviewer roles/codeowners requirement. The existing gate still
denies merge until this is demonstrated. No variables, rules or credentials are
changed by this PR. No operational authority is claimed.

## Proposed proportional test-only authority (requires independent Safety review)
GitHub required_reviewers accepts teams; the existing individual App bots
cannot be made required teams by CODEOWNERS. For the canonical, byte-checked
regression-test append only, the proposed dev lane uses the existing native
two-review rule AND the two source-pinned required App decisions as the
named-role enforcement mechanism. Both exact named PR reviews are still
independently revalidated against live HEAD/base, both status issuers and
the entire bounded status history must match, and a failure/error is terminal
for that HEAD. Re-read roles immediately before the single squash PUT; verify
closed state, parent, tree and dev ancestry. All existing server rules remain.
Do not enable until Safety accepts this scope-specific substitution and the
real credential/merge path is demonstrated. External review/comment withdrawal
is not atomic with the separate App status; residual race remains, which is why
this proposal is limited to canonical regression tests and is not production
authority. The legacy integrator retains its native named-review requirement.
Product candidates remain Draft in this lane; their existing full VM and
native named-role authority are unchanged. No settings/protection changes,
no admin observer, and no new service needed for this proposal.
