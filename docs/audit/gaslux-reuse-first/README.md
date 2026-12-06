# Gaslux reuse-first audit snapshot

This offline snapshot records public source metadata observed on 2026-12-06.
See [GASLUX_PROGRESS.md](../../../GASLUX_PROGRESS.md) for conclusions, exact
test scope, blockers and next actions.

- `pr-graph.json` captures the open PR dependency graph and subsequent checks
  for parent drift, closed predecessors and normalized patch equivalence.
- `fork-*`, `*-tree-diff.tsv` and `*-patch-ids.tsv` capture the comparisons
  with Libertix, Hop and their forks. `native-source-tips.json` and
  `api/*-tree.tsv` identify the inspected native upstream trees.
- The API snapshots retain repository identifiers, refs, SHAs, states and
  check outcomes. Free-text bodies, user details, credentials, artifacts
  and logs were excluded. `test-results.txt` retains test IDs and counts.
- `*-refs.tsv` record the original public ref listings. `object-refs.tsv`
  records the refs and object IDs from the local comparison repository.
  The Git object store and exported test workspaces were omitted.

The three Python scripts were preserved from the investigation. Work on a
copy of this directory when rerunning them. `pr_graph.py` and `fork_audit.py`
expect a bare `objects.git` next to the scripts, populated from the public
sources at the recorded refs. `fork_refs.py` and `fork_audit.py` can contact
GitHub. The scripts regenerate the initial graph and fork outputs; later
graph annotations are preserved in this snapshot.
