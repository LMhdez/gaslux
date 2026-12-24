# Stopped work: preservation snapshot

Work was stopped at the maintainer's request on 2026-12-24.
This branch is an archive, not an integration candidate. Do not merge it.
No PR or release is created for this snapshot.

`candidates/` preserves the current code and documentation of each local
Gaslux worktree, including uncommitted source changes. `manifest.json`
records exact source heads, preserved trees and snapshot commits.
Snapshot commits retain their source history as parents.

Credentials, virtual environments, build caches and untracked machine
evidence are not included. The original local worktrees remain intact.
Nested workflows are preserved as source, not activated as root workflows.

## State at shutdown

- PR #634 merged into dev as `86a1e0174b6176a94a429fec200a10e2f1a99de3`.
- Main remains `e4095d4bcc4238fe0c82618256757f93ed21447c`.
- The automatic agent clock and builder workflows were manually disabled.
- No distro was promoted to stable and no release was published.
- Seven historical issues were closed with preservation evidence.

## Evidence and unfinished work

- PR #634 passed eleven candidate checks, including three independent
  real QEMU workflow executions. The original vanished FD's historical
  identity remains unproved; no uncertain-FD refusal was weakened.
- Windows validation run 51620885997 built the main/dev composition and
  passed 14 C# contract tests without skips. It did not test Standalone
  or the entire C# suite.
- The local native PowerShell fix passed 11 installation-guard selectors,
  5 metadata tests, 17 focused Pester tests and 22 CachyOS fixtures.
  It preserves stdout formatting and keeps stderr separate.
- CachyOS trust changes still lack Linux validation. The latest review
  raised an overlong-line Include-parser concern; no resolution or
  production acceptance is claimed by this archive.
- Other backend snapshots remain partial. Windows recovery, trusted
  producer binding, distro lifecycle acceptance, main protection and
  signed release gates are not satisfied by preserved code or green mocks.

The project is not finished. This archive preserves work without claiming
that it is ready to install, release or merge.
