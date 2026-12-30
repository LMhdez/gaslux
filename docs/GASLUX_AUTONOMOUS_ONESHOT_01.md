# GASLUX — AUTONOMOUS-ONESHOT-01

## Candidate reconciliation observation — 2026-12-24 UTC

At the reconciliation check, [#605](https://github.com/LMhdez/gaslux/pull/605)
was open at `854f34ac3fb4d557af475a3c2418875eced74ed9`, with its two
commits retained, and [#609](https://github.com/LMhdez/gaslux/issues/609)
remained open. Main was `e4095d4bcc4238fe0c82618256757f93ed21447c`;
dev was `86a1e0174b6176a94a429fec200a10e2f1a99de3`. The latter lacks
the historical OpenCode generator paths, so this follow-up is based on the
preserved #605 head, not an asserted dev-equivalent implementation.

The candidate prevents summing a partial token-usage list as a complete
session total: every model session must have a proxy receipt count matching
its forwarded calls; individual missing or invalid token fields remain
unknown. Warmup remains separate. These counts do not measure monetary cost.
The repetition gate still checks revalidated checkpoints before blocking
new inference; its static AST checks are readiness hints, not acceptance.
The existing dependency inventory scans `from ... import ...` but not plain
`import gaslux_dependency`; this unresolved limitation can omit a dependency
from the mission binding. Do not treat the mission binding as complete.

On Windows, six focused tests passed with import-only compatibility shims;
these do not establish Linux sandbox behavior. The full one-shot test class
could not run its dependency test because Windows lacks `O_NOFOLLOW`; the
unmodified normal import also fails because Windows lacks `resource`.
The original [failed generator job](https://github.com/LMhdez/gaslux/actions/runs/51299425337/job/158476218841)
on exact head `854f34ac3fb4d557af475a3c2418875eced74ed9` recorded six Qwen
calls: one skill, two globs and three reads (one read error), with no edit or
test command. The generator rejected the absent native-operation witness as
designed. The trace does not establish why Qwen stopped or why the read failed;
no deterministic harness defect was demonstrated. The witness contract test
and two focused usage-metrics tests passed with Windows import shims, but this
does not prove real Qwen recovery or measure monetary cost.
Independent Safety review, Linux execution and functional acceptance remain
unresolved. No new model, CI, QEMU, or physical-disk test was performed by
this follow-up.

### Import-binding follow-up — 2026-12-24 UTC

The candidate now inventories static `import` and `from` statements in the
target and recursively in discovered local `.py` modules. It binds their exact
bytes and rejects absent, ambiguous, oversized or unbound modules, relative
imports, and local packages/dotted imports rather than guessing. A missing
editable module also fails closed. Discovery is capped at 64 local files and
half `MAX_TASK` bytes. This supersedes the plain-import limitation above, not
the other acceptance blockers.

This is not a complete Python import resolver: it checks local files in the
source root and `assets/live`. Remaining standard-library names must have a
top-level root listed by the running interpreter, resolve component-by-
component with non-executing import finders, and, unless built-in or frozen,
originate under that interpreter's `stdlib`, `platstdlib` or configured
`DESTSHARED` paths. Each `from module import name` must resolve to a safe
submodule, an attribute already present in a verified loaded standard-library
module, or a static top-level binding in the module source; local modules use
the static-source check. Standard-library source reads are bounded by
`MAX_TASK`; unavailable, oversized or unresolved names and star imports fail
closed.
This rejects absent submodules such as `json.no_such_submodule`, modules
unavailable on this runtime (for example, `posix` on Windows), and names
shadowed outside its standard-library paths. It proves availability only for
the generator's current Python runtime, not a different target runtime. The
current Windows Python reports no `DESTSHARED` while placing extensions such
as `select` under `DLLs`; Windows extension availability is therefore not
claimed. The documented test host is Linux. Unknown third-party modules,
conditional or optional imports, relative imports and local packages can be
rejected even when a real environment could resolve them. Dynamic imports,
conditional or runtime-generated exports not already present in a verified
loaded module, runtime path changes and custom import hooks are not proved by
this inventory; the mission hash must not be described as a complete runtime
dependency proof.

Independent reviews found stdlib host-availability and dotted-import gaps.
The local candidate now resolves each import component using `BuiltinImporter`,
`FrozenImporter` and `PathFinder` without importing parent packages, then
requires standard-library origins and validates imported names without running
the parent package. Nine focused import-binding `OneShotDevelopment` tests
passed using Windows compatibility shims for unavailable POSIX APIs and a
mocked bounded reader. Coverage includes unavailable specs, out-of-root
origins, host-unavailable `posix`, invalid dotted modules and from-list names,
static local exports, configured extension directories and an untrusted
`urllib` parent whose code must not execute. Two focused usage-metrics tests
and the native-operation witness test also passed with Windows shims. The
ordinary unittest import remains blocked because Windows lacks `resource`;
the shims do not validate Linux sandbox behavior.
`py_compile`, `ruff check --select F,E4,E7,E9` and `git diff --check` passed.
Full Ruff checks remain red, but comparison with `854f34ac` found no additional
Ruff diagnostics in the two Python files; formatter checks were already red on
the baseline files. Supported Linux execution, full dependency suite, real
Qwen recovery and functional acceptance remain unverified. These edits are
uncommitted on top of `854f34ac3fb4d557af475a3c2418875eced74ed9`; no PR head,
merge or issue state was changed.

Before the fix, the focused positive test errored and six negative cases
failed to reject. The Windows follow-up used import-only `resource`,
`ctypes.CDLL(None)` and Unix-socket shims and a mocked bounded file reader;
it therefore does not validate `O_NOFOLLOW`, Landlock or Linux isolation.
No supported Linux Python was available in the local WSL distribution; Docker
was not running. Real Qwen recovery remains unverified.

### Runtime and workflow recheck — 2026-12-24 UTC

The existing CLOCK workflow was reported `disabled_manually` by the Actions
workflow API. The repository Actions-permissions API returned HTTP 403:
`Resource not accessible by personal access token`. This does not establish
which other permissions the account has. No dispatch or permission change was
attempted. The candidate remains local on `854f34ac3fb4d557af475a3c2418875eced74ed9`;
the earlier failed Qwen run was not repeated.

The generator's venv Python and the sandbox's `/usr/bin/python3` have not been
shown equivalent on Ubuntu 26.04, and the workflow contract tests run separately
on Ubuntu 24.04. Consequently the current host-based standard-library check is
not proof of sandbox availability. Comparing interpreter identities, versions,
standard-library paths and module specs in the actual environments remains
necessary before treating that gap as closed.

### Focused local recheck — 2026-12-24 UTC

The requester reported that an Owner-account Actions dispatch also returned
HTTP 403 `Resource not accessible by personal access token`. This follow-up
did not independently retry or verify that dispatch. The disabled workflow and
unavailable supported local Linux Python leave interpreter equivalence and
real Qwen recovery unverified. The existing failure shows no completed edit;
the evidence does not establish a deterministic witness-harness defect.

Four focused tests passed on Windows with import shims and a mocked bounded
reader: unavailable host stdlib, unavailable stdlib specs, untrusted parent
package non-execution, and the native edit/test witness contract. These tests
do not validate Linux isolation, target interpreter equivalence or Qwen.
No code, workflow, PR or remote ref was changed in this recheck.

### Candidate dispatch preflight — 2026-12-24 20:18 UTC

The local candidate is now commit `f6996f608aac95438e633ddbac867a62966713f6`,
whose parent is the preserved #605 head
`854f34ac3fb4d557af475a3c2418875eced74ed9`. At this observation #605 still
pointed to that parent; main was `e4095d4bcc4238fe0c82618256757f93ed21447c`
and dev was `e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`. The candidate
branch was not present among the queried remote heads.

The CLOCK workflow API still reported `disabled_manually`; the main workflow
blob was `33e9236af20bcac1d5923a3194b20c3a2b779a56`. For a non-main
`opencode-probe` with `probe_provider=local`, the candidate workflow's cloud
steps and publisher paths are gated off; the read-only progress job may run.
Enabling the workflow is global, however, and its schedule can separately start
main-branch jobs, including paths with write authority. The requester previously
reported an Owner dispatch HTTP 403. No permission failure was retried.

No workflow was enabled or dispatched: the candidate was not published and
has not passed supported-Linux validation. No new Qwen result or artifact
exists. The prior witness failure and target-runtime equivalence remain open.

### Local Qwen probe result — 2026-12-24 20:36 UTC

Run [51660783088](https://github.com/LMhdez/gaslux/actions/runs/51660783088)
used candidate `f6996f608aac95438e633ddbac867a62966713f6`, before the later
runtime-equivalence workflow change. Its local-only artifact shows the pinned
`ollama/qwen3.5:9b` route ran for 703.85 seconds, then failed `CLI_TIMEOUT` in
`native_stage_1`. The proxy recorded four completed calls and one denied call
with `UPSTREAM_BODY_TIMEOUT`; the native tool trace contains skill/search/read
activity but no edit or test. `probe-local-candidate.json` is `idle` with no
updates, so the witness correctly rejected this run. It is evidence of a real
local Qwen invocation, not a successful coding demonstration. Cloud and
publisher paths did not run.

At the current #605 head
`a9bac4425c97764764cfcf1ecb87d2321c8e0a89`, the new generator-versus-sandbox
Python identity check remains unexercised. A6 reviewed its exact diff and found
no high-confidence defect. The identity fields establish same-installation
equivalence on the runner, not standard-library content hashes or per-module
resolution; a probe failing before both identities are collected also leaves
no structured identity JSON.

The timeout trace showed the generic missing-test prompt spent native calls
glob-searching for context already preselected by the generator. The candidate
now passes those exact related-test paths into a bounded prompt, which directs
Qwen to read only the implementation and preselected tests before writing the
test file and running its exact test command. A focused regression test covers
that routing. Local Python AST parsing and `git diff --check` passed; the
focused unittest could not import on Windows because the test runtime requires
the POSIX-only `resource` module. Linux Actions validation and a probe of the
latest workflow head remain pending.

### Runtime-equivalence probe — 2026-12-24 20:45 UTC

Run [51664016490](https://github.com/LMhdez/gaslux/actions/runs/51664016490)
used `ce3056af5716e51f17f528769506155904533f17`. The identity artifact shows
both interpreters resolve to `/usr/bin/python3.14`, CPython 3.14.4, the same
stdlib root, extension directory and module-name set. The only reported
difference is `sysconfig.get_path("platstdlib")`: the generator runs inside a
venv, so its configured path is the venv directory rather than `/usr/lib`.
Strict whole-object equality stopped the workflow before Ollama/Qwen ran. The
later candidate-required step also ran without generator evidence; it is now
guarded on successful Ollama startup to avoid that derivative failure.

The runtime check now records per-module `find_spec` origins and search
locations and compares those with interpreter/version/stdlib identity fields,
while retaining the venv-specific path as diagnostic evidence. Missing
resolution or any actual module/path mismatch still fails closed. This fix
was verified on the exact candidate in run 51664797556: the artifact reports
`equivalent: true` for generator and sandbox Python 3.14.4, CPython, stdlib,
extension-directory and module-resolution evidence. No Qwen execution occurred
in run 51664016490.

### Second local Qwen recovery probe — 2026-12-24 UTC

Run [51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556)
used exact head `53edfa90f39e417d5980603253fe904b8e4c6e82`. The
`publisher_contracts` job passed, and the runtime-equivalence check passed.
The local `ollama/qwen3.5:9b` generation then timed out after 959.94 seconds
at `native_stage_1` with `CLI_TIMEOUT`; the proxy recorded one denied request
with `UPSTREAM_BODY_TIMEOUT`. The trace contains bounded skill/read operations
but no accepted edit or test, and `probe-local-candidate.json` remains `idle`.
The required-candidate gate failed, so this is a real Qwen invocation but not
a successful coding demonstration. It repeats the timeout failure from
51660783088 after the prompt correction; the two-attempt correction limit is
reached, and no further Qwen retry is warranted without a concrete new cause.
The bounded result and artifact links were also posted on [PR #605](https://github.com/LMhdez/gaslux/pull/605#issuecomment-8053385653).

### Deadline follow-up — 2026-12-25 UTC

On #605 head `f58cbaffaa700d33e05d07268164d40a7432c0eb`, the three
generator artifacts were re-examined without repeating inference. In
[51299425337](https://github.com/LMhdez/gaslux/actions/runs/51299425337),
the CLI exited normally after six calls, the last with finish reason `stop`.
The fixed telemetry records a skill, reads and globs, but **no edit or test**;
`NATIVE_OPERATION_WITNESS` therefore correctly rejects it. The evidence does
not identify why the model stopped or why one read failed.

In [51660783088](https://github.com/LMhdez/gaslux/actions/runs/51660783088),
four completed calls consumed 539.73 seconds and the remaining request was
denied with `UPSTREAM_BODY_TIMEOUT`; the session budget was 690 seconds.
The first prompt evaluation alone was 334.703 seconds. In
[51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556),
the first two completed calls took 345.54 and 76.82 seconds, including
338.001 and 52.745 seconds of reported prompt evaluation. The third body read
took 523.46 seconds and timed out; its usage is unknown. The CPU-only model
snapshot reported `size_vram: 0`. These observations identify budget
exhaustion during an incomplete body read, with costly measured prompt
evaluation, but do not establish why the unfinished inference was slow or
attribute the timeout exclusively to any one component.

There was also a distinct deadline-enforcement defect: the proxy set the
socket inactivity timeout once, before the request, while the body loop only
checked its absolute deadline before and after `read1`. A late read could
therefore block beyond the remaining session budget; the controller waits for
that worker during cleanup. The local proxy now sets the next body read's
socket timeout to the remaining deadline, failing closed if the CPython
response socket is unavailable. It does not shorten or raise any configured
budget, alter acceptance or claim to stop Ollama computation. Socket inactivity
timeouts do not prove a hard wall-clock limit for trickled HTTP headers or
internally repeated reads. Cloud transport is unchanged.

The existing runtime/stdlib equivalence artifact from
[51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556/artifacts/17801263347)
is reused for that run's CPython 3.14.4 environments; it is not a validation
of these later proxy bytes. A socketpair regression and request-scope and witness
tests ran on Windows Python 3.15 with import-only POSIX/socket-server shims;
they are not Linux sandbox or end-to-end inference evidence. The normal
Windows suite cannot import `resource`; Linux validation remains pending.
This fix bounds an identified overrun, not the model's prefill or a successful
edit. No new Qwen attempt was made: a causal explanation for the missing edit
and a tested hypothesis capable of producing one remain open. No acceptance
gate is relaxed.

### Fractional session budget — 2026-12-25 UTC

The timeout investigations exposed a separate deterministic budget defect:
the proxy rounded the remaining session budget **up to one second** when
opening an upstream request. If less than one second remained, an idle
upstream header read could therefore outlast the session. A socketpair test
using the real handler and `HTTPConnection` reproduced a one-second timeout
with a 0.4-second session; it failed on the previous code.

The proxy now refuses to forward if the budget is exhausted after checkpoint
or request preparation, otherwise passes the actual remaining fractional
budget and reapplies it to the local socket after sending the request.
The existing response-body deadline and fail-closed witness remain in force.
This only bounds an individual idle socket wait: trickled headers, writes,
cloud transport and multi-read library operations do not have a proven
hard wall-clock bound.

On local Linux WSL2, five focused socket and real Unix-proxy tests passed
using checksum-verified CPython 3.13.18. A wider 43-test workspace run had
42 passes and one failure in `test_landlock_read_write_network_negative_probes`
(`b'FAIL' != b'PASS'`); this WSL environment is not evidence that the
Landlock boundary works. Historical runs 51660783088 and 51664797556 report
body timeouts, not this header edge case; their telemetry does not establish
that the fractional-budget defect occurred or caused either failure. No
new Qwen inference or recovery is claimed.

The existing Ubuntu 24.04 [contracts job](https://github.com/LMhdez/gaslux/actions/runs/51746908446/job/159970596296)
subsequently passed all 43 workspace tests, including both new regressions and
the Landlock negative probe, on candidate `923b7e4b7045934749e5757bd3317375bdef56de`.
It checked out merge composition `ba69200e82c05759c51b74561f1c7ff92c5e9fce`;
the candidate and composition have identical proxy and workspace-test blobs.
Model and publishing jobs were skipped. The workflow was restored to
`disabled_manually`; the Ubuntu result does not explain the separate WSL
Landlock failure.

### Pre-send budget revalidation — 2026-12-25 UTC

Review found that the fractional-budget check still preceded request metrics
and JSON processing. Those operations could consume the remaining budget
before the upstream call. The proxy now rechecks the original, unchanged
session/per-route deadline immediately before forwarding: expired requests
are denied without calling the upstream or incrementing `forwarded`; otherwise
the local connection or cloud opener receives only the remaining time. It
does not restart or extend the per-route window.

A deterministic clock and metrics test exercises session and per-route expiry
and remaining budgets through the actual handler, including local, Ollama and
cloud routes. Six focused tests passed on local Linux WSL2 with
checksum-verified CPython 3.13.18, including the real Unix proxy transport.
This does not prove a hard wall-clock bound for trickled HTTP data or identify
the cause of either historical Qwen timeout. No inference was repeated.

On candidate `06814b57aadd3b46d6970c07d83e70c196bc8c7b`, the existing
Ubuntu 24.04 [contracts job](https://github.com/LMhdez/gaslux/actions/runs/51747593889/job/159972820568)
passed all 44 workspace tests, including the new deterministic regression and
the Landlock negative probe. Its merge composition
`ef4a4bde4e3c8783ad921f83eed55fb01baf0fc6` has the same proxy and test blobs
as the candidate. Model and publication jobs were skipped; the workflow was
restored to `disabled_manually`.

### Forwarded-only metrics — 2026-12-25 UTC

Review found that a request denied by the pre-send deadline check still added
request and inference entries in `finally`, including a `None` token-usage
row. That could make the real `execution_metrics` consumer reject otherwise
complete usage from earlier calls. Metric values are now prepared before the
deadline check but appended only for a counted upstream attempt. A forwarded
attempt that subsequently fails still records missing usage as `None`; an
attempt count does not prove that the provider received the request.

A deterministic real-handler test completes one request with numeric usage,
then expires the next during component accounting. It verifies all
per-attempt metric arrays remain aligned with `forwarded` and that the actual
consumer retains the prior token totals. Seven focused tests passed on local
Linux WSL2 with checksum-verified CPython 3.13.18. This accounting fix does
not identify the cause of the historical Qwen timeouts; no inference was run.

On candidate `8d3b5febe72db44695b68bb5ed21a3ec4ed51a76`, the existing
Ubuntu 24.04 [contracts job](https://github.com/LMhdez/gaslux/actions/runs/51748290460/job/159975019437)
passed all 45 workspace tests, including the new accounting regression and
Landlock negative probe. Merge composition
`11f7da9f35f14391a300f7146c94db98b9f149c1` has the same proxy and test blobs
as the candidate. Model and publication jobs were skipped; the workflow was
restored to `disabled_manually`.

### Sanitized read failure observation — 2026-12-25 UTC

The pinned OpenCode
[CLI](https://github.com/anomalyco/opencode/blob/f4e363c8295fa90a03dddc451882fffe8fbce357/packages/opencode/src/cli/cmd/run.ts#L710-L715)
emits the complete tool part for an error, and its
[processor](https://github.com/anomalyco/opencode/blob/f4e363c8295fa90a03dddc451882fffe8fbce357/packages/opencode/src/session/processor.ts#L186-L197)
sets `state.error` to an error message. The harness already receives this
event in memory but previously discarded the message. Its existing native
observation now counts only fixed read-error categories: the pinned read
tool's [not-found, binary and offset messages](https://github.com/anomalyco/opencode/blob/f4e363c8295fa90a03dddc451882fffe8fbce357/packages/opencode/src/tool/read.ts),
the existing pre-execution-denial signatures, `OTHER`, or `UNAVAILABLE`
for a missing/non-string message. No error text, paths, prompts, responses,
IDs or credentials are retained. Classification is a message-signature hint,
not independent proof of a cause; unknown or attacker-controlled messages can
produce `OTHER` or imitate a signature. Counts are recomputed from complete
events and do not alter any acceptance, sandbox or witness rule.

The historical receipt did not retain the message, so this cannot identify
the failed read in run 51299425337 retrospectively or explain why Qwen stopped.
No new inference is implied or authorized by this diagnostic.

On candidate `87fb3e236a2357a96fe103e3d296ba60edfcaa1a`, the existing
feature-factory [Linux contracts job](https://github.com/LMhdez/gaslux/actions/runs/51731927373/job/159922742433)
passed all 41 workspace tests, including the privacy and real subprocess
observer tests. Its checkout was merge composition
`e76b083207286a63134b489884259d7ef687ae0e`; the candidate and composition
have identical native observer and workspace test blobs. The model and
publication jobs were skipped. The workflow was restored to
`disabled_manually`; this is not an OpenCode or Qwen inference test.

### Linux validation request — 2026-12-25 UTC

The Owner authorized a controlled enable/restore of an existing workflow.
The existing feature-factory pull-request `contracts` job runs the workspace
suite on Ubuntu 24.04, including the local response deadline regression.
Its model and publishing jobs do not run for #605's pull-request event.
The exact PR merge composition must be checked against the candidate proxy
and test blobs; a green general integrator check is not a substitute.
Enabling the workflow also exposes its scheduled main-branch path, so the
enable window must be short and restored before its next scheduled execution.
No new Qwen attempt is justified by the deadline fix alone: it addresses
cleanup overrun, not an evidenced cause of the missing model edit.

The controlled pull-request run
[51713374221](https://github.com/LMhdez/gaslux/actions/runs/51713374221/job/159862576629)
passed the existing Ubuntu 24.04 `contracts` job on head
`a45c6cf32950a31d014a60a96e0fa2224a9773fc` and merge composition
`412ce50066d1285fbe7534b37578d3aa9b4351d7`. The composition's proxy and
workspace-test blobs matched that head. All 36 workspace tests, including
the socket deadline regression, passed; Qwen, model, publisher and other
non-contract jobs were skipped. The workflow was restored to
`disabled_manually`; CLOCK remained disabled. The run did not execute a
model or establish successful generation.

A subsequent regression exercises the proxy handler itself with socketpairs
and a stalled local HTTP body. It requires a bodyless `502` and exactly one
`UPSTREAM_BODY_TIMEOUT`, with no completed inference. On Windows with
import-only shims, it passes with the fix and times out as expected when the
deadline helper is disabled. Supported Linux validation of this additional
test passed on Ubuntu 24.04 in
[51713706133](https://github.com/LMhdez/gaslux/actions/runs/51713706133/job/159863619526),
alongside the original deadline test and all 37 workspace tests. The run's
head was `17944efade647fadd915155fde5a1e293031d224`, its checked-out merge
composition was `a970d56dd1718c46761dcfbd4611442c1423b5b3`, and the proxy
and test blobs matched the head. Model and publication jobs were skipped;
the feature-factory workflow was restored to `disabled_manually`, and CLOCK
remained disabled. This validates the offline boundary, not real Qwen
recovery, Linux isolation under the model, or a full installer transaction.

### Content-free prompt accounting — 2026-12-25 UTC

The native local proxy receipt now records `request_components` for each
forwarded call. Each entry contains `validated` and `forwarded` byte counts
for fixed categories `system`, `developer`, `user`, `assistant`, `tool`,
`tools`, `other` and `total`. Role categories sum the serialized JSON message
objects, including their metadata; `tools` is the serialized declaration
array, and `other` includes JSON structure and remaining request fields.
The component counts sum to `total`; the forwarded total matches the existing
`request_bytes` measurement. Counts before routing/compaction and on the
forwarded body make those changes measurable without retaining strings,
tool names, identifiers, paths, credentials, headers or message content.
An unavailable count is `null`, not zero. Exact aggregate lengths still
disclose sizes, so this is not a claim of zero information leakage.

The accounting is enabled only on the existing native local path, after
request validation; it does not change request bytes, tools, timeouts,
permissions, acceptance, witness or isolation. It records no denied request
that was not forwarded. Bytes do not determine tokens, cache reuse, actual
prefill work or per-component timing. Earlier artifacts cannot be
retroactively decomposed, and no new inference or successful recovery is
claimed from these counters.

On candidate `b310a14c14d0f1322494be60711d1f6809e42412`,
[Linux contracts 51716003718](https://github.com/LMhdez/gaslux/actions/runs/51716003718/job/159871102984)
passed all 39 workspace tests, including aggregate-only accounting, compaction,
real Unix proxy forwarding and timeout rejection. The tested merge composition
was `5dbed2bf2e2d3d00caa2da5570f69d7311cb4b8c`; proxy, native-runtime and
workspace-test blobs matched the candidate. Model and publication jobs were
skipped; the feature-factory workflow was restored to `disabled_manually`.
This is offline contract evidence, not a model measurement.

Implementação parcial, sujeita a Safety independente e integração. A Definition of Done
integral **não está satisfeita**: falta uma comparação funcional real com estas alterações.
Agente: OpenAI Codex; conta GitHub da execução: `Dinisiho`. Não há promoção de backend.

## Baselines e investigação

Checkout observado: `main@07885afb86a48ad44aeefefabaa342aa3bfa495b`;
produto: `dev@b65d5127facef5fd065b972ea0b76222c9c7691e`.
Foram consultados AGENTS.md, AI_POLICY.md, CONTRIBUTING.md, ARCHITECTURE.md,
RELEASES.md, as skills context-management/failure-analysis/task-planning/history-reuse,
os contratos funcionais, os quatro workflows de agentes e os módulos de isolamento,
progresso, routing, checkpoint, geração e publicação relevantes.

A [PR #601](https://github.com/LMhdez/gaslux/pull/601) é referência metodológica,
não uma baseline de instalação completa. Usa mídia exata, pesquisa upstream,
reutilização do laboratório Q4OS/Hop, diagnóstico do log série real e controlos
negativos. Distingue live boot de instalação, retorno ao Windows e recuperação.
O gerador atual já tem isolamento, escopos multificheiro, oráculos, migração de
checkpoints como propostas não confiáveis e feedback limitado. Reutiliza-se isso.
Não se repete o desenvolvimento Nobara.

Observações verificadas:

| Evidência | Resultado e implicação |
|---|---|
| [CLOCK #51288015909](https://github.com/LMhdez/gaslux/actions/runs/51288015909), log lido | 74 PRs de produto abertas antes/depois, redução zero, `ORPHAN_BRANCH` na #431. CI verde não mediu entrega funcional. |
| [Factory #51293772366](https://github.com/LMhdez/gaslux/actions/runs/51293772366), log lido | `no_unclaimed_historical_reconciliation`; um ciclo pode terminar sem trabalho elegível. |
| [Probe #51156466002](https://github.com/LMhdez/gaslux/actions/runs/51156466002), jobs/steps | Falhou no requisito de candidato Qwen aceite; o passo de geração terminou verde. Os logs/artefactos desse job devolveram HTTP 403, pelo que a causa interna não foi inferida. |
| [PR #600](https://github.com/LMhdez/gaslux/pull/600), descrição e diff integrados | Documenta escrita seguida de timeout e leituras de ficheiro inexistente. O fence e o conselho para escrever diretamente já estão em main; não são reimplementados. |
| Histórico #597 e execuções CLOCK recentes | O trigger inverso Integrator→CLOCK já foi removido. Cancelamentos de runs pendentes não provam cancelamento do modelo ativo: GitHub conserva apenas um pending por grupo, mesmo com `cancel-in-progress: false`. |

As falhas têm causas de contrato, contexto, agendamento, elegibilidade e runtime,
além do comportamento do modelo. As lacunas gerais descobertas por nome de módulo
continuam a ter objetivos menos específicos que os contratos registados; este patch
não certifica a conclusão funcional desses objetivos amplos.

Documentação oficial consultada:

- OpenCode [CLI](https://github.com/anomalyco/opencode/blob/v1.19.6/packages/web/src/content/docs/cli.mdx)
  e [Zen](https://github.com/anomalyco/opencode/blob/v1.19.6/packages/web/src/content/docs/zen.mdx),
  na versão usada. `--session`/`--continue` conservam sessões, mas não substituem a
  revalidação externa dos bytes; não se restaura scratch arbitrário.
- Ollama [context length](https://docs.ollama.com/context-length): contexto aumenta memória;
  mantém-se o contexto revisto de 16384, não o máximo anunciado pelo modelo.
- Catálogo Zen corrente e regras de admissão existentes: preço zero e ferramentas.
  A documentação web OpenRouter devolveu HTTP 403; não se assumiu disponibilidade.
- GitHub Actions [limites](https://docs.github.com/en/actions/reference/limits) e
  [concorrência](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).
  Permanecem runners standard, limites existentes e serviços gratuitos admitidos.

## Alterações integradas no mecanismo existente

`prepare_task` produz um contrato antes da inferência: identidade/base, hash do objetivo,
preimages/dependências, escopo, comando de aceitação, mínimo de casos e guardrails.
Uma dependência GASLUX importada e ausente fora do escopo admitido bloqueia a geração.
O objetivo textual não é duplicado no contexto. As sessões nativas conservam uma
referência compacta à missão completa e ao papel da etapa atual.

O orçamento de sessão usa a velocidade de descodificação medida no warmup e nas
chamadas reais, com margem e estimativa menor para as duas edições de consumer dos
contratos registados. Amostras inválidas usam os limites anteriores. Nenhuma medida
pode aumentar os tetos de chamada, sessão ou job. O preflight de isolamento local
passa a preceder o carregamento do modelo.

Três rejeições consecutivas da mesma categoria no mesmo binding bloqueiam nova
inferência. A segunda repetição já seleciona a reconstrução existente; o bloqueio
fica fundamentado no relatório e no feedback persistido. Mudanças de contexto
invalidam esse binding. Um checkpoint continua a ser revalidado antes desse bloqueio;
aceitação, scope, AST, testes, Safety e Publisher mantêm-se separados.

Cada tentativa recebe `mission_sha256` e métricas: sessões do modelo, checkpoints
revalidados, tempo observado das chamadas de inferência, tempo de validação,
tokens reportados e aceitação funcional do candidato. Uso de tokens ausente é `null`,
nunca zero. Warmup permanece no campo próprio. Tempos de inferência incluem transporte;
tempos de validação incluem verificações determinísticas, não apenas CPU de testes.
Um checkpoint não conta como conclusão, e aceitação do gerador não significa integração.

O piloto PR existente é autorizado também para a branch exata desta missão, com a
lacuna real pendente `test-gap-q4os-preflight`. Continua local, sem credenciais cloud,
sem Publisher e sem merge. Os gates de main dos jobs privilegiados não mudam.
Não se criam workflows, agentes, serviços ou dependências de produção.

## Validação reproduzível e limites

```sh
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_dev_autonomy.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_agent_trusted_publish.py
GASLUX_FUNCTIONAL_TEST_SOURCE=/path/to/2dcbca09531e2eed8860de366d1de5f17feed8e5 \
  python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_functional_contracts.py
python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_workspace.py
```

Passaram 72 testes de geração, 93 de autonomia, 17 do Publisher e 4 dos contratos
com a fixture fixada pelo workflow. O dev atual já contém as funções e não serve
como fixture de pré-implementação desses três contratos. A suíte workspace tem
35 testes, com 2 falhas e 2 erros neste kernel sem Landlock; o resultado foi
reproduzido no main base sem alterações. Não se omitiram esses testes.
Sintaxe Python e `git diff --check` passam. Ruff não aponta problemas nas linhas
acrescentadas; os ficheiros base já têm dívida de lint/formatação.
Actionlint 1.7.7 valida o workflow com a exceção local da etiqueta `ubuntu-26.04`,
que essa versão antiga não conhece e que os jobs reais já utilizam.

Uma tentativa real com OpenCode 1.19.6, catálogo Zen corrente e dev exato recusou
`LANDLOCK_UNAVAILABLE` em 0.02s, antes de inferência ou execução de testes.
O ambiente não foi desprotegido para contornar essa recusa.
A comparação real foi iniciada no CLOCK existente:
[run #51296294107](https://github.com/LMhdez/gaslux/actions/runs/51296294107),
`role=opencode-probe`, `probe_gap=test-gap-q4os-preflight`, `probe_provider=compare`.
Usa main base, não este patch; o resultado e o ensaio PR posterior devem ser lidos
nos checks dos respetivos SHAs. Não se infere um candidato aceite do estado do job.

Não existe ainda um ganho de produtividade medido antes/depois. Para comparar,
usar mesma missão, base, versões e critérios, e os receipts `gen-cloud.json` e
`gen-local.json` do CLOCK. Comparar aceitação funcional, elapsed, tokens (ou
indisponível), sessões/tentativas, revalidações, repetição e saídas do backlog.
Não usar número de commits/PRs como produtividade. Os ensaios desta sessão não
publicam candidatos nem introduzem intervenção humana dentro da geração;
esta intervenção de engenharia não é contabilizada como autonomia do sistema.
Não há estimativa inventada de tokens, taxa de sucesso ou custo faturado.

## Critérios de aceitação

| ID | Estado desta entrega |
|---|---|
| AC-01 | Contrato e dependências antes da inferência; objetivos gerais ainda exigem especificação funcional mais completa. |
| AC-02 | Escopo multificheiro existente preservado e testes verdes; ensaio real multificheiro deste patch não demonstrado. |
| AC-03 | Checkpoints existentes continuam sujeitos a revalidação; testes de recuperação verdes. Sem nova prova real de interrupção. |
| AC-04 | Rotas/cooldown/fallback existentes preservados; prova real de recuperação deste patch pendente. |
| AC-05 | Diagnósticos e reparação limitada preservados; testes verdes. |
| AC-06 | Novo bloqueio de repetição com binding exato testado; reconstrução existente preservada. |
| AC-07 | Testes de rejeição de scope, bytes, sintaxe, casos insuficientes e oráculos verdes; isolamento local bloqueado corretamente. |
| AC-08 | Deduplicação existente preservada; suíte de autonomia verde. Sem publicação neste ensaio. |
| AC-09 | Encaminhamento ao Safety/Integrator existente pela PR; integração não demonstrada. |
| AC-10 | Serviços gratuitos admitidos e limites mantidos; sem hardware ou dependência paga novos. |
| AC-11 | Pendente: o run real [51299425337](https://github.com/LMhdez/gaslux/actions/runs/51299425337/job/158476218841) terminou em `NATIVE_OPERATION_WITNESS`; seis chamadas Qwen não produziram edição nem teste. Não há recuperação funcional demonstrada. |
| AC-12 | Pendente: o run cloud [51296294107](https://github.com/LMhdez/gaslux/actions/runs/51296294107) terminou sem candidato aceite (`UPSTREAM_UNAVAILABLE`/503 e quota 429); não prova disponibilidade ou aceitação atual. |
| AC-13 | Não demonstrado: métricas foram acrescentadas, mas não existe comparação controlada antes/depois no mesmo runtime e missão. |
| AC-14 | Os 186 testes principais reportados e os quatro testes focados mais recentes passaram localmente; as 4 falhas/erros da suíte workspace são baseline. Linux, CI no candidato atual, Safety independente e aceitação funcional permanecem pendentes. |

A regra ativa `gaslux-production-target-confinement` impede atualizações de branches
fora de main/dev/stable. Não se altera a regra nem se usa bypass. Resultados posteriores
podem ser anexados ao corpo da PR sem modificar os bytes testados. Não há autorização
para stable, discos físicos ou para o implementador aprovar o próprio Safety.

Este dossier contém apenas AC-01 a AC-14. Não foi localizada definição canónica para
AC-15 a AC-25 no material local nem na pesquisa direcionada por `AC01`, `AC-25` ou
`GASLUX-AUTONOMOUS-COMPLETION-01`; não se inventam critérios ou estados para os 11 itens.
O conteúdo AC disponível e esta atualização permanecem locais, sem permissão de push.

## Adenda dos logs reais após a primeira publicação

O conector GitHub da mesma conta conseguiu ler o job histórico cujo download CLI
fora recusado. O run #51156466002 durou 401.56s na geração local e recusou
`NATIVE_COMMAND_SCOPE`, com cinco erros bash e dois read. A observação inicial de
HTTP 403 continua a descrever o cliente CLI, não indisponibilidade absoluta da prova.

O run #51296294107 terminou em falha. A cloud gastou 25.27s, com Gemini recusado
por `UPSTREAM_UNAVAILABLE`/HTTP 503 após chamadas completadas e OpenRouter por
quota HTTP 429; ambos sem candidato aceite. A fallback local gastou 699.75s e
recusou `CLI_TIMEOUT`/`UPSTREAM_HEADERS_TIMEOUT`. No primeiro request nativo,
325.987s foram avaliação do prompt e 7.029s descodificação: atribuir a duração
apenas à velocidade de geração seria um diagnóstico errado.

Estes logs motivaram uma correção local: `token_usage` pode conter `null` em
chamadas interrompidas. A primeira publicação não tratava esse valor no resumo.
O resumo corrigido mantém consumo desconhecido e a estimativa de sessão acrescenta
o tempo de avaliação dos prompts observado, sempre sob os mesmos tetos.
Os testes de regressão incluem ambos os casos. O corpo da PR identifica separadamente
o HEAD remoto e a correção local se a regra nativa impedir a atualização normal.


### Consumidor de bytes por componente — 2026-12-25 UTC

No HEAD remoto `bf8cef91479505f5b98d186f2f98d90131e5801b`, o proxy já emitia
recibos `request_components`, mas `execution_metrics` não os consumia. A alteração
Esta alteração agrega, no relatório final do gerador, bytes validados e encaminhados por
categoria fixa (`system`, `developer`, `user`, `assistant`, `tool`, `tools`,
`other`, `total`). O consumidor só marca a amostra completa quando cada recibo
está presente, corresponde ao número de pedidos encaminhados, contém inteiros
limitados e as categorias somam o total; caso contrário os agregados são `null`,
nunca totais parciais apresentados como completos. Uma sessão sem pedidos e com
recibo vazio válido reporta zero; ausência de recibo continua desconhecida.

Isto torna a medição existente utilizável pelo consumidor de relatórios e permite
comparar composição entre execuções sem conservar conteúdo, nomes de ferramentas
ou strings. Não converte bytes em tokens, não altera orçamentos, prompts,
encaminhamento ou aceitação, e não fornece hipótese causal para os timeouts
históricos. Não foi executada nova inferência Qwen. Commit publicado: `493a6e6e366d52bc41070fb01cea07cba705dfe7` (DCO sign-off).
Os quatro testes focados de métricas passaram localmente em Windows CPython 3.15
com shims de importação POSIX; não exercitam isolamento Linux. `py_compile` e
`git diff --check` passaram. O WSL disponível não tem `python3` e Docker não
estava ativo, portanto a suíte Linux não foi executada neste commit. O run
[51754128414](https://github.com/LMhdez/gaslux/actions/runs/51754128414) passou
`adversarial_contracts`, mas não executou a suíte do gerador. O run Linux
anterior [51748290460](https://github.com/LMhdez/gaslux/actions/runs/51748290460)
passou os 45 testes no head `8d3b5febe72db44695b68bb5ed21a3ec4ed51a76`, antes
desta alteração. Não se repetiu inferência Qwen nem se provou causalidade.


### Linux validation path check - 2026-12-25 UTC

The remote PR branch HEAD was confirmed as `51c95a309557ff8a4b06f1b08aa4bbbd4da08209`; #605 remains open and draft. The relevant command is `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py -v`.

No safe active GitHub path for that suite was available. `gaslux-agent-clock.yml` includes the generator suite but is `disabled_manually`; its probe path can also run `dev_generator`/Qwen. `gaslux-agent-feature-factory.yml` is also `disabled_manually` and does not run the generator suite. Neither workflow was enabled or dispatched. The active PR run [51754338154](https://github.com/LMhdez/gaslux/actions/runs/51754338154) succeeded at the exact HEAD but only ran `adversarial_contracts`; it is not generator test evidence. The last relevant Linux result [51748290460](https://github.com/LMhdez/gaslux/actions/runs/51748290460) passed 45 tests on the earlier SHA `8d3b5febe72db44695b68bb5ed21a3ec4ed51a76`.

Four focused metric tests passed locally with Windows import-only shims; this does not establish Linux behavior. No Qwen inference or merge was performed. Attempts to add a PR comment failed because the Enterprise Managed User token returned HTTP 403 for both GraphQL `addComment` and REST issue comments; this evidence is therefore recorded in the PR's dossier instead.

### Linux generator/proxy PR validation - 2026-12-25 UTC

The earlier note above recorded that no safe active Linux test route was available. This is superseded by a narrow addition to the existing `.github/workflows/gaslux-agent-integrator.yml` `adversarial_contracts` job: on `ubuntu-24.04`, it runs `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py -v`. The suite covers generator and native model-proxy contracts offline; it does not invoke Qwen or access model credentials. Workflow/job permissions, triggers, existing job conditions, and merge/release gates were not changed.

Run [51756763539](https://github.com/LMhdez/gaslux/actions/runs/51756763539) on exact code HEAD `87f4f2664f005bb84200043a95b55d1624957572` passed the added Linux step: 85 tests in 1.408 seconds, `OK (skipped=1)`. The PR remains open/draft; no inference or merge occurred.

### Local chunk/trailer deadline investigation — 2026-12-25 09:38 UTC

Executing agent: Copilot CLI, under the Owner's explicit LMhdez delegation.
Independent worktree/branch `fix/opencode-605-body-deadline-20261225`, based on
#605 head `cf86f62b75e3be6aa2da4e830df86614e51408c0`; correction and tests:
[`62785309b4daf1021603a0758b8408827c0a4488`](https://github.com/LMhdez/gaslux/commit/62785309b4daf1021603a0758b8408827c0a4488).
Live recheck: #605 open/draft, unchanged; main
`e4095d4bcc4238fe0c82618256757f93ed21447c`, dev
`e98ab45fa8d41ac81283336002a38bcbd365faaf`. Earlier snapshots and commits,
including their identities, are preserved; no history rewrite or merge.

Downloaded existing `gaslux-dev-opencode-evidence` artifacts and recomputed
numeric aggregates from `gen-local.json`, without prompts or inference:

| Run / exact source head | Complete calls | Proxy wall / provider prompt / provider decode (seconds) | Incomplete call |
| --- | --- | --- | --- |
| [51299425337](https://github.com/LMhdez/gaslux/actions/runs/51299425337) / `854f34ac3fb4d557af475a3c2418875eced74ed9` | 6/6 | 535.600 / 455.392 / 79.880 | None; normal CLI exit, witness rejected |
| [51660783088](https://github.com/LMhdez/gaslux/actions/runs/51660783088) / `f6996f608aac95438e633ddbac867a62966713f6` | 4/5 | 539.730 / 494.765 / 44.737 | 148.89 s, 414 body bytes, no final usage |
| [51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556) / `53edfa90f39e417d5980603253fe904b8e4c6e82` | 2/3 | 422.360 / 390.746 / 31.378 | 523.46 s, 4,409 body bytes, no final usage |

The complete-call residuals are 0.328, 0.228 and 0.236 seconds respectively:
they include transport, scheduling, processing and rounding, **not isolated
network measurements**. Provider timings show expensive prompt evaluation in
the completed calls. `UPSTREAM_BODY_TIMEOUT` and partial bytes place the later
failures after successful upstream HTTP headers/body progress; they are not
connection-establishment failures. They cannot distinguish unfinished prefill,
decode, provider stall or transport stall. `size_vram=0` is reported allocation,
not a complete hardware/CPU-contention diagnosis. Existing runtime/stdlib
equivalence is reused, not retested. No context/tokenizer or prompt change is
causally justified by these receipts.

**One reproducible correction:** CPython `HTTPResponse.read1()` on chunked
HTTP can internally read a chunk-size line or trailers repeatedly. A peer
trickling bytes every 40 ms keeps those reads active beyond the socket timeout;
the outer deadline checks cannot run until the method returns. Real TCP peers
reproduced 1.321 s and 1.213 s waits with a 0.35 s budget when the new watchdog
was removed. This demonstrates a current transport overrun mechanism, **not
that those historical Ollama responses used that framing or caused the missing
edit**; the receipts do not record HTTP transfer framing.

The local body guard now shuts down only its captured upstream socket at the
unchanged deadline, interrupting internal reads, classifying deadline expiry
as `UPSTREAM_BODY_TIMEOUT`, cancelling/joining its timer before leaving the
response context. A partial body never becomes HTTP 200 or a completed call.
Normal complete chunked SSE remains byte-identical. No budget, witness,
acceptance, cloud route, catalog, disk, firmware or recovery gate changes.
Header trickling, connect/send, client delivery, thread-scheduling latency and
actual Ollama computation cancellation remain outside this proof.

**Validation on the correction bytes (Linux WSL2/docker-desktop, CPython
3.12.16 restored from existing local APKs):**

- `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_body_deadline.py -v`:
  **3 PASS with `GASLUX_OPENCODE_BIN` pointing to real OpenCode 1.19.6**.
  The pinned musl release archive SHA-256 was
  `2a22da39d0b69681272f4daeb51316244eda5c3d606d9e507d61bbf5c1b868a2`,
  checked against the GitHub release asset digest. OpenCode consumed the real
  handler's Ollama-route 422, emitted a JSON error and no text/step-finish.
  Only loopback synthetic responses were used; no Ollama server or weights.
- Combined new suite and seven existing workspace tests: **10 PASS**, including
  stalled-body/header budgets, checkpoint and metrics expiry, preserved
  accounting and actual Unix-proxy forwarding/truncation. Run with
  `PYTHONPATH=auto_tests/tests`, the three-test module above plus
  `test_gaslux_opencode_workspace.WorkspaceTests.` selectors:
  `test_local_response_read_uses_remaining_deadline`,
  `test_proxy_rejects_stalled_local_body_before_session_deadline_overrun`,
  `test_proxy_bounds_stalled_headers_by_subsecond_session_budget`,
  `test_proxy_does_not_forward_when_checkpoint_spends_session_budget`,
  `test_proxy_rechecks_deadline_after_metrics_before_forwarding`,
  `test_expired_request_preserves_prior_forwarded_metrics`,
  `test_model_proxy_actual_unix_forwarding_and_truncation`.
- Negative control, replacing only the guard with `nullcontext`: **three
  expected failures**, both trickling cases and the real OpenCode case (generic
  `UPSTREAM_BODY` instead of timeout). The guard, not a model/prompt change,
  causes the tested improvement.
- Full `test_gaslux_opencode_workspace.py`: **43 PASS / 2 FAIL**. The identical
  Landlock negative-probe failure and native subprocess exit 127 reproduced
  with the untouched #605 proxy in this restored environment. The initial
  longer scratch path also exceeded AF_UNIX's path limit; using the worktree
  as `TMPDIR` resolved those three transport-test errors. These are not Ubuntu
  CI or native sandbox-admission proofs.
- `python -m ruff check auto_tests/tests/test_gaslux_opencode_body_deadline.py`,
  proxy `ruff check --select F,I`, and `git diff --check`: **PASS**.
  Broad proxy lint retains unrelated pre-existing style findings.
- Existing CI command
  `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py -v`:
  **83 PASS / 1 SKIP / 1 FAIL** in this restored environment; the checkpoint
  subprocess test received exit 127 rather than its expected controller stop.
  This is not a successful local execution of the whole existing CI step.

Windows OpenCode 1.18.34 and verified 1.19.6 synthetic attempts stalled during
startup/tool initialization; no successful Windows consumer result is claimed.
The existing integrator offline step now discovers this regression suite;
without the explicit installed-consumer environment variable, that one test
skips rather than downloading a CLI. No workflow was enabled/dispatched and no
new Actions success is claimed. Qwen was never retried; successful editing,
native witness, accepted candidate, recovery and a full autonomy cycle remain
unproven.

### Exact-candidate Ubuntu CI follow-up — 2026-12-25 09:46 UTC

Copilot CLI rechecked the existing
[run 51764949029 / job 160028594847](https://github.com/LMhdez/gaslux/actions/runs/51764949029/job/160028594847)
without rerunning CI. #605 is now open/draft at
`b7c1bee1c84ccf15c5af1329f211ed547ea049cc`, following the fast-forward
executed by the coordinating agent under the Owner's delegation, not by the
Owner personally; this agent did not modify that PR branch. Main remains
`e4095d4bcc4238fe0c82618256757f93ed21447c`; observed dev is
`803d6acaf51f865fb7facf252107acf81486aa18`.

The successful `adversarial_contracts` job checked out synthetic merge
`430ce85e37ef1f44dfb191ac5bf9109ac53d877b`, combining candidate `b7c1bee1`
with main `e4095d4`. Existing checkout logs identify that exact composition.
The coordinating agent compared the composition with `b7c1bee1` using the
GitHub Contents API, not a fetch of the merge object, and confirmed identical
blobs for `gaslux_opencode_model_proxy.py`,
`test_gaslux_opencode_dev_generator.py`, `test_gaslux_opencode_body_deadline.py`
and `.github/workflows/gaslux-agent-integrator.yml`.

On Ubuntu 24.04, the existing offline step recorded:

- `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py -v`:
  **85 tests, OK (1 skip)**, 1.307 seconds.
- `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_body_deadline.py -v`:
  **3 tests, OK (1 skip)**, 0.830 seconds. The skipped test was explicitly
  `test_installed_opencode_observes_timeout_without_partial_success`,
  requiring the installed-OpenCode opt-in.

This supersedes the earlier absence of Actions evidence for these correction
bytes, not the dated local failures or their limitations. CI validates the
offline proxy regression and generator contracts on the tested composition;
it **does not add a real OpenCode consumer invocation**, Qwen inference,
successful editing, witness, accepted candidate or recovery proof. The earlier
local Linux OpenCode 1.19.6 synthetic-consumer result remains separate evidence.
This follow-up is documentation-only on the agent's own branch; no CI dispatch,
#605 comment, PR-head modification, merge or history rewrite was performed.

### Local header deadline follow-up — 2026-12-25 10:02 UTC

Copilot CLI inspected #605 at `69c07bc1a1ee0d33cd6d5ae876739fae8358e316`;
`dev` was `5e981a6e6327ab841dee401161a634a76ae38f80` and `main` was
`e4095d4bcc4238fe0c82618256757f93ed21447c`. This is a local, unpublished
increment, not an exact-head CI result. The default authenticated account
reported `push: false`; it was not the authorized `LMhdez` account. At
2026-12-25 10:04 UTC the explicitly selected `LMhdez` token reported
`push: true`. No push was attempted.

At 2026-12-25 10:06 UTC, the existing candidate branch was still at
`69c07bc1a1ee0d33cd6d5ae876739fae8358e316`; GitHub reported it protected
by active repository ruleset `28200894` with an `update` restriction.
The branch-protection endpoint separately returned 404; this does not negate
the active ruleset. No bypass or push was attempted. The Owner authorized
Windows-only validation for an explicitly experimental candidate, not a Linux
pass or production acceptance.

A local synthetic HTTP peer trickling a header byte every 40 ms reproduced
1.282 seconds to reject a response despite a 0.35-second session budget.
The local proxy now interrupts the captured upstream socket during status
and header parsing at the same deadline, including cleanup of a response
returned concurrently with expiry. It reports `UPSTREAM_HEADERS_TIMEOUT`
without a successful or completed response. The existing body guard uses the
same socket watchdog. No witness, budget, provider route or acceptance gate
was relaxed.

On Windows CPython 3.15, `python -B -m unittest discover -s auto_tests\tests
-p test_gaslux_opencode_body_deadline.py -v` passed four tests, including
trickled status/header, chunk/trailer and complete-response cases; the
installed-OpenCode consumer test was skipped. Seven existing focused
deadline/metrics and native-witness contract tests also passed with
import-only Windows shims for Linux interfaces. Ruff checks and
`git diff --check` passed. Linux execution of these new bytes is pending:
the existing WSL2 environment failed to start with `HCS/0xc0350008`, and
Docker's Linux engine was unavailable. Neither shim results nor historical
CI on another SHA establish Linux sandbox behavior.

The pre-existing untracked `test_gaslux_opencode_native_witness.py` and its
`.witness-investigation` lab remain unmodified and unverified. Their synthetic
model intends to drive real native skill/read/edit tools, but successful
execution has not been demonstrated. The test's marker, non-root and IPv4
route checks do not independently establish a network or mount namespace;
the accompanying lab script requires externally established isolation and
must not be run on the host as-is. It does not exercise the production
namespace/Landlock/proxy path. No Qwen call was repeated: the header
reproduction does not establish why Qwen omitted the required edit or
whether historical responses trickled headers. Connect/send, cloud transport,
client delivery, scheduling and upstream computation cancellation remain
outside this proof; an accepted native candidate is still unproven.

### Header deadline Ubuntu CI follow-up — 2026-12-25 10:12 UTC

The [adversarial contracts job](https://github.com/LMhdez/gaslux/actions/runs/51768231168/job/160039180097)
passed on Ubuntu 24.04 for #605 head
`bbcefb9d45b82bde530995b7dc26d178a5d5c67e`. Checkout used synthetic merge
`9e7d06f22903e9f84fbf641838a837329fd0be76`, whose parents were main
`e4095d4bcc4238fe0c82618256757f93ed21447c` and that head. GitHub Contents
API comparisons confirmed identical blobs between the head and merge:

| File | Git blob |
| --- | --- |
| `auto_tests/tools/gaslux_opencode_model_proxy.py` | `0b3da37481d6637cb3dfaa5a8c833287c7ad15ff` |
| `auto_tests/tests/test_gaslux_opencode_dev_generator.py` | `7873330ae1450cf9952a38b8e1ee718766dc8e18` |
| `auto_tests/tests/test_gaslux_opencode_body_deadline.py` | `d7370f13663d828943593fabb714a20c52a75154` |
| `.github/workflows/gaslux-agent-integrator.yml` | `ae946c166ca4f825c62ea40dbfb508cd594c4b3c` |

- `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_dev_generator.py -v`:
  **85 tests, OK (1 skip)**, 1.712 seconds. The skipped
  `test_import_statements_reject_host_unavailable_platform_module` requires
  `posix` to be unavailable; it was available on this runner.
- `python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_opencode_body_deadline.py -v`:
  **5 tests, OK (1 skip)**, 1.635 seconds. The installed-OpenCode consumer
  test was skipped because its opt-in was absent.

This is Linux evidence for the offline contracts and synthetic socket peers,
not an OpenCode consumer run, Qwen inference, successful native witness,
accepted candidate or recovery proof. The separate untracked witness
experiment remains unverified. These results belong to the cited head and
merge composition, not to this later documentation-only commit.

### Redundant candidate ref cleanup — 2026-12-25 10:16 UTC

Copilot CLI, using the authorized `LMhdez` account, deleted only the remote
`fix/opencode-605-body-deadline-20261225` ref with an exact
`--force-with-lease` precondition on
`bbcefb9d45b82bde530995b7dc26d178a5d5c67e`. The deletion succeeded and
`git ls-remote --heads` subsequently returned no matching ref. The commit
remained an ancestor of open draft #605 head
`8cce40dbf0d0b344f40f41ee17ef1dba9ace9523`. No open PR referenced the
candidate as head or base; a post-deletion recheck covered 66 open PRs.

The local branch and worktree remained at `8cce40db` after deletion, with
the pre-existing untracked witness test and investigation directory
preserved. This is repository cleanup only: no merge, native-witness
validation or inference is implied.

### Qwen context-cost hypothesis — 2026-12-25 10:27 UTC

Copilot CLI re-examined the existing
[51299425337](https://github.com/LMhdez/gaslux/actions/runs/51299425337),
[51660783088](https://github.com/LMhdez/gaslux/actions/runs/51660783088) and
[51664797556](https://github.com/LMhdez/gaslux/actions/runs/51664797556)
receipts; no new inference was run. In the last run, for
`test-gap-q4os-preflight` on dev `e9ff6c6b85ce1581da100b7d11d5d536d9da81b2`,
the first completed call reported 4,140 prompt tokens and 338.001 seconds of
prompt evaluation; the second reported 52.745 seconds. Forwarded request
sizes were 15,465, 18,359 and 27,693 bytes. The third response had 4,409
body bytes but no final usage before timeout; its cost cannot be attributed
to prefill, decoding or transport from that receipt. The earlier prompt
narrowing was already present in this run.

**Testable hypothesis:** for this gap, avoiding an optional read of a
preselected related test may save a tool turn and reduce subsequent request
context and CPU prefill time. The receipts do not identify which file produced
the 9,334-byte third-request increase and do not establish this hypothesis.
At the failed run's dev SHA, the preselected related test was 4,270 bytes;
at observed dev `32ef2b895030e67e0af872026cec1a278db4b5f4` it was 16,752
bytes (SHA-256
`7d581e0e10660c9e9dfd3590d780749ea392821691165ff5da13791bda90b2`).
The deterministic static-name indexes are 299 and 676 bytes respectively.
For the current input the isolated stage prompt grew from 715 to 1,417
bytes. These are bytes, not token counts or measured inference savings.

For missing-behavioral-test stages only, the controller now supplies a
bounded, sanitized index of static test names from already bound references.
It explicitly labels the index incomplete and not proof of coverage, and
the agent may still inspect a related file when necessary. Missing, invalid
or oversized evidence falls back to the earlier prompt. Aggregate completed
read-event categories and an index-used flag permit a future probe to
distinguish target/related/other reads without retaining paths or contents;
these are untrusted CLI events, not independent proof of filesystem reads.
Permissions, session budgets, exact test command, independent validation and
`NATIVE_OPERATION_WITNESS` are unchanged.

A single future local Qwen probe can use the same gap and a pinned dev SHA,
then inspect the index flag, read categories, per-call request-byte components,
reported prompt timing and the existing skill/edit/test witness. A related
read means the proposed avoidance did not occur; a lower duration alone is
not causal proof because runner, model cache and source bytes can differ.
Successful native editing, test execution and independent acceptance remain
separate gates.

Ten focused unit tests passed on Windows CPython 3.15 with import and
filesystem shims, including missing-index fallback, sanitized telemetry and
the unchanged witness's missing-skill/edit/test rejections. The existing
deadline suite passed four tests and skipped the opt-in OpenCode consumer.
Ruff `--select F,E4,E7,E9` and `git diff --check` passed. These checks do not prove
Linux isolation or model behavior. The existing Qwen workflow was
`disabled_manually`; the local Linux/Docker runtime was unavailable. It was
not enabled or dispatched, and no Qwen retry or accepted candidate is claimed.

At 2026-12-25 10:31 UTC, Linux
[CI job 160047596913](https://github.com/LMhdez/gaslux/actions/runs/51770845022/job/160047596913)
passed on synthetic merge `72427375627d2f7d60d6608270165321531d1b38`,
with parents main `e4095d4bcc4238fe0c82618256757f93ed21447c` and candidate
`535a05baff93a004e9b10fb8bf1121797129ae0d`. The generator suite ran 88 tests
(one skip because `posix` is available); the deadline suite ran five (one
skip: installed OpenCode was not opted in). These are offline tests, not a
native inference or isolation proof. At observation, the main branch ref
also pointed to `e4095d4`; the PR API's base SHA field instead reported
`07885afb86a48ad44aeefefabaa342aa3bfa495b`.

### Qwen execution-route recheck — 2026-12-25 10:35 UTC

Authenticated as `LMhdez`, the Actions
[workflow API](https://api.github.com/repos/LMhdez/gaslux/actions/workflows/427057385)
returned **HTTP 200** with this response body:

```json
{"id":427057385,"node_id":"W_kwDOVwhDG84ZdGDp","name":"Gaslux autonomous GitHub agents","path":".github/workflows/gaslux-agent-clock.yml","state":"disabled_manually","created_at":"2026-11-22T18:49:47.000+00:00","updated_at":"2026-12-24T20:50:36.000+00:00","url":"https://api.github.com/repos/LMhdez/gaslux/actions/workflows/427057385","html_url":"https://github.com/LMhdez/gaslux/blob/main/.github/workflows/gaslux-agent-clock.yml","badge_url":"https://github.com/LMhdez/gaslux/workflows/Gaslux%20autonomous%20GitHub%20agents/badge.svg"}
```

`disabled_manually` is distinct from GitHub's
[`disabled_inactivity`](https://docs.github.com/en/rest/actions/workflows#get-a-workflow)
state; GitHub also assigns it when its disable API is called. It establishes
the reported disablement category, not who disabled it or whether the motive
was a security gate; the response and existing run history do not establish
that reason. Treat the pause as intentional and do not bypass it. The exact
main and #605 workflow files include a 15-minute schedule and `workflow_run`
triggers in addition to the local-only dispatch, so enabling the workflow
would expose more than a single probe. Its Ollama setup also writes to `/tmp`,
which is prohibited for this task.

At this observation, #605 was `d31fb443d7945bece78fea75bcbb8250c56744de`,
main was `e4095d4bcc4238fe0c82618256757f93ed21447c`, and dev was
`32ef2b895030e67e0af872026cec1a278db4b5f4`. The separate feature-factory and
builder workflow resources were also `disabled_manually`. GitHub reported
the research-model and observer-rank resources active, but those workflow
files were absent from both observed main and #605 and present on dev. The
dev research-model workflow runs two model variants for a different JSON
patch task and uses `/tmp`; the observer workflow targets a different ranking
task and also uses `/tmp`. Neither tests this native OpenCode hypothesis.
Active integrator CI is offline only. Resource state alone is not proof that
a workflow is dispatchable on the intended ref.

The local pinned Ollama model was unavailable, Docker's Linux daemon was not
running, and WSL listed only a stopped Docker Desktop distribution. No workflow,
probe or permission was enabled or dispatched; no inference was repeated.
A concrete future route is a separately reviewed, explicitly authorized
single-shot Linux runner for this exact gap and pinned candidate/dev/model,
with project-local scratch, no Publisher credentials, and the existing
Bubblewrap, Landlock, proxy, budgets, witness and independent acceptance
unchanged. Its `/tmp` usage must first be resolved without weakening those
boundaries; no such ready route was established by this check.

### Guard-only single-shot preparation — 2026-12-25 10:41 UTC

The Owner requested local preparation only: no publication, dispatch, paused
probe activation or Helium-branch changes. At observation, #605 was
`cf0f81a7f6a962755fa2cf2705c926d6e9a194ec`, main was
`e4095d4bcc4238fe0c82618256757f93ed21447c`, and dev had advanced to
`448d3f3e305505ba515576654ec28e4d38906fb2`. CLOCK and feature factory were
still `disabled_manually`; the existing promotion-readiness workflow was
active.

The local candidate adds only a **guard-only** manual job to that existing
workflow, on the #605 branch and with `contents: read`. Its default is off;
the existing main-only promotion report is unchanged. The guard admits only
an explicit first dispatch by `LMhdez` with exact 40-character candidate and
dev SHAs, matching checkout and live branch refs. It then **always refuses**
with `SINGLE_SHOT_TMP_POLICY_BLOCKED`; it starts no model or inference.
The first-attempt check rejects reruns but does not prevent a second distinct
dispatch. These checks are preparation, not a completed execution path.

The blocker is concrete: the unchanged native boundary creates a writable
`/tmp` tmpfs and the native process sets `TMPDIR=/tmp`, whereas this task
prohibits writing there. Host scratch configuration alone does not remove that
inside-sandbox path. Making the experiment runnable would require a separately
reviewed solution that meets the scratch restriction without weakening or
silently changing the mandatory isolation, preflight or witness. No solution
is assumed here. The selected gap must also still exist on the freshly pinned
dev SHA, and candidate/dev identities must be checked again after setup.

The causal hypothesis remains the earlier optional-related-read reduction:
the 2026-12-24 receipt shows a 4,140-token, 338.001-second first prefill and
growing request bytes, not the cause of the later timeout. One eventual
local-Qwen session can compare the index flag, categorized read events,
request-byte components and reported timings, retaining the exact
skill/edit/test witness and independent acceptance. Those CLI events and timing
alone do not establish causal savings or successful generation.

The intended trial is one `test-gap-q4os-preflight` probe using only the
existing `ollama/qwen3.5:9b` route (model digest
`56671c2ab9385f9cfcb404638e32cd62d88e3501d44822208363c010179a3c90`),
OpenCode 1.19.6 and the existing 2,400-second local-session ceiling. The
current guard provisions none of these. In particular it cannot substantiate
a model execution, current gap availability or isolated scratch safety.

No inference job, downloaded model, additional service, cloud credential or
publishing authority is introduced by this local guard. Five guard unit tests,
a YAML structure check, Ruff and `git diff --check` passed locally; no Linux
or GitHub execution of this new candidate is claimed. The existing integrator
offline-test job is locally configured to run those guard tests if this
candidate is separately published later; no publication is implied.

### Native temporary-path investigation — 2026-12-25 10:47 UTC

The guard's `SINGLE_SHOT_TMP_POLICY_BLOCKED` is a deliberate local policy
refusal, **not an observed Qwen or Bubblewrap error**. Previously,
`gaslux_opencode_parent_boundary.sandbox_base()` mounted a private tmpfs at
the namespace path `/tmp`; the native launcher set `TMPDIR=/tmp` and its
Landlock child explicitly allowed writes there. This is not a bind of the
host `/tmp`. The OpenCode skill preflight also inherits that environment
before the Landlock child starts. Existing receipts do not prove that any
particular OpenCode operation actually wrote a file there.

The candidate now mounts an empty controller-created directory read-only over
native `/tmp`, moves the native temporary environment to
`/scratch/home/tmp`, and removes the Landlock write grant for `/tmp`. The
namespace launcher checks that `/tmp` is read-only and the scratch path is a
real, writable directory before skill preflight or model work. A writable mount,
redirected path, unavailable scratch or failed inspection is rejected. This
narrows writes; namespace, network, existing Landlock checks, proxy budgets,
independent validation and `NATIVE_OPERATION_WITNESS` are not weakened. It
has not yet been validated in an actual Linux namespace.

This fixes only the native launcher's path: independent candidate-test
sandboxes still use `sandbox_base()` with a writable namespace `/tmp`, even
though they set `TMPDIR=/scratch`. A program can ignore that variable. The
controller's `tempfile.TemporaryDirectory()` also uses the host's configured
temporary root, which a future runner must set to a verified directory under
its project workspace before starting Python. The old CLOCK setup separately
writes host `/tmp`. These remaining paths mean the guard **continues to
refuse**; the local candidate is not an executable single-shot route.

Windows-focused unit tests cover mount construction, unsafe collisions,
writable or redirected paths, fixed diagnostics, the actual native launch
arguments and unchanged witness rejection. The Linux Bubblewrap test is
present but skipped locally: the Docker Linux daemon is down and WSL lists
only stopped Docker Desktop. No CI, workflow dispatch or model was started.
Ruff's `F401` on the isolated-runtime file is pre-existing at
`cf0f81a7`; the remaining selected lint checks pass.

On local Windows CPython with import shims, nine focused native tests ran:
eight passed and the real Linux Bubblewrap case skipped. Separately,
`python -B -m unittest discover -s auto_tests/tests -p test_gaslux_qwen_single_shot_guard.py -v`
passed all five guard tests. `git diff --check` passed. These are not evidence
that a Linux bind mount or Landlock policy actually worked.

### Main and local compatibility recheck — 2026-12-25 10:54 UTC

The Owner corrected the apparent main advance: GitHub's branch API and
`refs/heads/main` both reported `e4095d4bcc4238fe0c82618256757f93ed21447c`.
The PR API's older `.base.sha`,
`07885afb86a48ad44aeefefabaa342aa3bfa495b`, is also the computed merge base;
it was not the main branch tip. #605 remained at
`cf0f81a7f6a962755fa2cf2705c926d6e9a194ec`.

The committed PR and main produced merge tree
`f067c089a54e6cd923d566c9f0533fd62991cb1b` without a reported conflict.
The tracked local patch applied to a disposable project-local index for that
tree, and neither new guard file existed there. The index and patch were
removed after checking; no branch, repository index, worktree checkout, rebase or remote
ref was changed. This is textual compatibility only, not Linux or inference
validation. The guard remains fail-closed and the single-shot route remains
incomplete pending a compliant, independently reviewed execution path.
### Shared sandbox scratch follow-up — 2026-12-25 11:02 UTC

The local candidate now remounts the private namespace `/tmp` read-only in
`sandbox_base()` and defaults `TMPDIR`, `TMP`, and `TEMP` to `/scratch` for
all its callers, including candidate, regression and style sandboxes. The native
launcher retains its separate read-only overlay, scratch directory and
preflight; `NATIVE_OPERATION_WITNESS` is unchanged. This is a stricter shared
runtime change, not a Linux compatibility result. The new Linux tests check
the mount flags and a scratch tempfile, and reject a deliberately writable
replacement mount without writing a file under `/tmp`. They have not run here.

The local guard-only job now creates a private directory in the checkout and
exports it as all three host temporary variables. Before running Git, the
guard checks the canonical workspace and scratch path, owner, permissions,
non-symlink type, and all three variables, then forwards them into Git's
otherwise sanitized environment. Wrong paths, ownership, permissions and
symlinks are rejected by offline tests. This does not confine arbitrary host
processes and is not an isolated Ollama provisioner.

Fourteen focused Windows tests with POSIX import shims ran: twelve passed and
two Linux Bubblewrap cases skipped. WSL listed only a stopped Docker Desktop
distribution and the Docker Linux engine was unavailable; neither was
started. These results do not prove Linux mount, Landlock, native execution or
Qwen behavior. The guard still returns `SINGLE_SHOT_TMP_POLICY_BLOCKED`; no
functional single-shot provision/inference route has been implemented or
validated. In particular, the existing disabled CLOCK Ollama installer uses
`/tmp` and is not a permissible substitute. An isolated model provisioner,
Linux validation and review remain necessary. No inference, dispatch, push,
merge or change to a paused workflow was made.

At this observation #605 remained open at
`cf0f81a7f6a962755fa2cf2705c926d6e9a194ec`, main at
`e4095d4bcc4238fe0c82618256757f93ed21447c`, and dev at
`448d3f3e305505ba515576654ec28e4d38906fb2`. The
[existing PR CI](https://github.com/LMhdez/gaslux/actions/runs/51771808998/job/160050699354)
passed for the published head, not for these local changes.
