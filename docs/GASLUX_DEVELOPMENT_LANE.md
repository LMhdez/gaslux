# Separate development from production authority

The legacy production pause remains true. Three distinct opt-ins are staged:
- GASLUX_DEVELOPMENT_ENABLED=true: isolated research, inference and tests.
- GASLUX_DEV_DRAFT_ENABLED=true: dedicated Publisher, exact artifact validation,
  current dev, compare-and-create candidate refs; never update an existing ref.
- GASLUX_DEV_MERGE_ENABLED=true: canonical test-only reviews, role states and
  one exact merge to dev; requires the prior opt-ins and App gates enabled.
All require GASLUX_PRODUCTION_MERGE_ENABLED=false in the paused lane.
No invalid or missing flag authorizes the new lane. To stop it, set all three
opt-ins false, retain production pause and cancel running jobs. Existing
denial-only status revocation remains available; no grants outside the lane.
No new workflows, identities, settings changes, disk or stable authority.

## Scope and independent roles

The conditionally accepted model uses the existing native two-review rule and
source-pinned Safety (5936904) and Owner (5936940) App statuses for the
byte-checked SUPERVISED_TEST_SCOPE only. Both real named reviews, CI,
current parent, terminal failure/error history, exact status issuer/base,
and lack of technical objection remain mandatory. Review entrypoints skip
all product/media/dynamic/multifile scopes; no dynamic assessment fallback
in this lane. Status publication skips product and revocation invalidates
old out-of-scope positive decisions, never grants them. Legacy product
gates remain unchanged; product merge is denied in the new lane. Existing
full VM and native named-role enforcement are required for product.

## Provider confinement and closure

Actual caller non-bypass for the seven existing rulesets, strict dev and
main-exclusive protections, and live source-pinned states are rechecked.
No administrative credential, hidden-actor inference, or broad bypass.
The existing GITHUB_TOKEN Integrator must return merged_by as the exact
github-actions[bot] (41898282), not the human dispatch actor. Send one exact
squash PUT; on ambiguous response, GET-only reconciliation. Only confirmed
exact closed PR with correct actor, parent, tree and dev ancestry counts.
An unresolved response raises DEV_MERGE_OUTCOME_UNRESOLVED; stop and
reconcile before a later attempt. No in-call retry. Before any send the existing Integrator uploads a durable
reservation artifact binding PR/HEAD/base. The next serialized run checks
previous workflow/job identity and reservation/outcome metadata, with contiguous
workflow run numbers across all branches/events and a reviewed initial anchor;
missing or
incomplete evidence after a possible send requires exact closed-state,
actor, parent, tree and dev ancestry before another attempt. Unresolved open
PRs block all later sends. No retry on rerun. A successful no-send receipt
allows progression. Missing/expired history or bounded-scan overflow fails
closed; manual reconciliation/review is required. No extra service or credential.
External comment/review withdrawal is not atomic with the provider's
separate status update. The residual race is accepted only conditionally for
canonical tests; final readbacks do not eliminate it.

## Deployment and evidence

#446 remains Draft until final Safety review. Deployment in main is subject
to the existing protected main authority (#438/#26); no manual bypass.
Read-only CI and mocked positive closure do not prove actual write credentials.
Reuse the existing disposable gaslux-merge-lab and credentials for the
authorized positive/negative pilot; do not use administrative human tokens
as a substitute. Live Publisher creation, native denied operations, real
review/status/merge/closure and actual merged_by still require evidence.
Historical reconciliation remains read-only. CLOCK legacy keyboard publisher
remains paused (create-then-update is incompatible with current rules).
#445's exact inference pilot does not transfer to this HEAD.
Success metric: verified integrated PRs, not workflow or Draft counts.
