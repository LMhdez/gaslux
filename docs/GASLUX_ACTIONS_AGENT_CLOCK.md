# GASLUX — GitHub Actions native scheduler and specialist agent runtime

## GASLUX-OPENCODE-MULTIMODEL-01 · 2026-12-07 UTC

O `dev_generator` da [PR #480](https://github.com/LMhdez/gaslux/pull/480) usa o OpenCode 1.19.6 fixado pelo SHA-256 do Factory. O CLOCK fornece um checkout de `dev` com credenciais Git não persistentes. O controlador confirma o SHA corrente, exporta a árvore permitida e entrega ao broker apenas a tarefa, os ficheiros relevantes e fontes upstream públicas com commit e licença verificados. O modelo pesquisa estes dados, propõe edições pelo SHA da versão que leu, executa a suite offline fixa e pode corrigir resultados RED.

O OpenCode corre em Bubblewrap com rede privada. Os dois sockets autorizam o MCP e o proxy de inferência. O broker aplica Landlock e só aceita caminhos admitidos para a tarefa. Os testes usam uma segunda namespace com a árvore do candidato montada para leitura, recursos limitados e ficheiros temporários privados. O controlador compara o journal com os eventos nativos do OpenCode e repete os testes sobre os mesmos bytes após a saída do broker. O Factory e o Publisher continuam a validar o artefacto contra `dev`. O Integrator verifica o candidato publicado e os mesmos checks obrigatórios de GitHub no SHA exato.

| Fornecedor | Elegibilidade e acesso |
| --- | --- |
| OpenCode Zen | Catálogo público com ferramentas, preços de texto a zero e contexto suficiente. Em 7 de dezembro, DeepSeek V4.1 Flash Free, MiMo V2.6 Flash Free e Big Pickle indicavam 200 mil tokens de contexto. O cliente oficial usa a identidade pública para modelos gratuitos. [Catálogo](https://opencode.ai/zen/v1/models) · [Documentação](https://opencode.ai/docs/console/models/) |
| GroqCloud | `openai/gpt-oss-120b` através da chave de uma organização mantida no plano Free. Os limites efetivos estão na conta. [Modelo](https://console.groq.com/docs/model/openai/gpt-oss-120b) · [Limites](https://console.groq.com/docs/rate-limits) |
| Gemini Developer API | `gemini-3.5-flash-lite` através de chave de um projeto sem Cloud Billing no Free Tier. O proxy usa o endpoint oficial compatível com OpenAI. [Preços](https://ai.google.dev/gemini-api/docs/pricing) · [Compatibilidade](https://ai.google.dev/gemini-api/docs/openai) |
| OpenRouter | Apenas variantes nominais `:free` com suporte a ferramentas, catálogo a zero e limite de preço a zero no pedido. O limite documentado é de 50 pedidos por dia e 20 por minuto sem compra de créditos. [Variantes](https://openrouter.ai/docs/guides/routing/model-variants/free) · [Limites](https://openrouter.ai/docs/api_reference/limits) |
| Ollama | Fallback no runner com Qwen 3.5 9B e o digest validado pelo Factory. O controlador verifica o contexto carregado pelo servidor. [Qwen 3.5](https://ollama.com/library/qwen3.5) |

Os fornecedores autenticados podem ser configurados no ambiente GitHub `gaslux-dev-inference`. Antes de guardar uma chave, restrinja os branches de deploy a `main`. Para um `opencode-probe` autenticado antes do merge, permita temporariamente o branch exato da PR após rever o seu HEAD. Para operação contínua, mantenha apenas `main`. Guarde os segredos dos fornecedores que vai usar nesse ambiente, `GASLUX_GROQ_FREE_API_KEY`, `GASLUX_GEMINI_FREE_API_KEY` ou `GASLUX_OPENROUTER_FREE_API_KEY`. As chaves chegam somente ao controlador de inferência. O ambiente `gaslux-main-publisher` continua reservado à publicação autenticada a partir de `main`. Zen pode operar sem configuração de chaves. A seleção usa a ordem de programação revista, presença no catálogo, suporte a ferramentas, contexto e limites por chamada. Uma recusa de quota arrefece o fornecedor pelo `Retry-After` dentro da execução e o controlador reinicia o OpenCode com o seguinte fornecedor. O runner só prepara Ollama quando o fallback é necessário ou quando o ensaio pede a comparação.

ChatGPT Plus tem login oficial no Codex CLI e no provider OpenAI do OpenCode. A documentação oficial de autenticação baseada em conta no Codex em CI desaconselha esse mecanismo em repositórios públicos. A documentação atual do Google AI Pro descreve créditos para chaves pagas e um depósito mínimo ao configurar uma nova conta de faturação pré-paga. O CLOCK usa as rotas gratuitas descritas na tabela. [OpenCode ChatGPT](https://opencode.ai/docs/providers/#chatgpt) · [Codex em CI](https://developers.openai.com/codex/auth/ci-cd-auth) · [Google AI Pro](https://ai.google.dev/gemini-api/docs/google-ai-plans)

Para comparar uma tarefa, o `workflow_dispatch` do próprio CLOCK aceita `role=opencode-probe` e `probe_gap` igual ao identificador de uma lacuna atual. Compara os fornecedores elegíveis dentro do orçamento e o Qwen no mesmo SHA de `dev`, em sessões separadas. O artefacto `gaslux-dev-opencode-evidence` regista modelo, tempo, operações validadas, contagem de testes, tokens reportados, motivo de rejeição e os candidatos aceites no ensaio. A comparação dispensa credenciais do Publisher. O papel `auto` usa o caminho de publicação existente após a integração em `main` e o próximo ciclo ou conclusão de CI reacorda o Integrator.

**Evidência em 2026-12-07 UTC.** Em `dev@cc2051821e1a4ffeeb1e437846ec4aaae1fd72e9`, o executável oficial passou o preflight real de skill e ripgrep em Bubblewrap. A máquina Cloud devolveu `ENOSYS` para Landlock e os endpoints públicos do Zen devolveram HTTP 429 em chamadas de disponibilidade. O [primeiro ensaio no GitHub](https://github.com/LMhdez/gaslux/actions/runs/47905813944) parou em `BWRAP_NAMESPACE_DENIED` no runner Ubuntu 24.04. A [segunda execução](https://github.com/LMhdez/gaslux/actions/runs/47906378540) confirmou a admissão na imagem Ubuntu 26.04. Para a tarefa Bazzite, o Zen recusou a chamada por quota e pediu 14 317 segundos de espera. A execução real com Qwen 3.5 9B completou oito respostas no proxy, carregou a skill e investigou os ficheiros. A nona chamada excedeu o limite de 110 segundos antes de o agente concluir uma edição. Ambos os resultados ficaram em `idle`. O limite por chamada local foi revisto para 220 segundos, mantendo o limite de sessão e o teto de 2 048 tokens de saída do perfil compacto original.

A [PR #502](https://github.com/LMhdez/gaslux/pull/502) integrou `764b8dc0a653cb5c4328a17f4587da3e94cdab47` em `main` durante os ensaios. A sua seleção dá prioridade a capacidades em falta e reconhece o teste Bazzite pelo nome existente. Na composição atual, a pesquisa upstream confirmou o ficheiro `tools/vm/calamares/calamaresvm.py` em [Hop `ac63adc8`, MIT](https://github.com/Arjun-Ingole/hop/blob/ac63adc88ce0536edd53fb9b96043eb872ac3588/tools/vm/calamares/calamaresvm.py) para `q4os-calamares-integration` e `configs/baseline/profiledef.sh` em [Archiso `8e3ead17`, GPL-3.0](https://github.com/archlinux/archiso/blob/8e3ead17e1e5cfde503534d23be918b8787d3dd3/configs/baseline/profiledef.sh) para `cachyos-archiso-integration`.

No [primeiro ensaio Q4OS](https://github.com/LMhdez/gaslux/actions/runs/47908040618), o Qwen completou seis respostas e atingiu o limite original por chamada. Na [repetição](https://github.com/LMhdez/gaslux/actions/runs/47909432277), o limite de 220 segundos permitiu duas chamadas de 205,90 e 200,98 segundos. A sessão completou oito respostas e atingiu o teto de 850 segundos antes de entregar um candidato validado. O proxy enviou uma única chamada ao Zen e aplicou a pausa pedida de 12 885 segundos. A comparação exige uma resposta aceite de um fornecedor cloud gratuito. A publicação, a CI do candidato, o merge em `dev` e o próximo ciclo agendado dependem dessa validação e da integração protegida da [PR #503](https://github.com/LMhdez/gaslux/pull/503) em `main`.

## Operational design, 2026-11-22 UTC

The **main/default branch** owns the clock workflow `.github/workflows/gaslux-agent-clock.yml`: `schedule` at minute 37 each hour, plus manually invoked `workflow_dispatch`. It runs on GitHub-hosted runners, not ChatGPT tasks. `dev` provides the reusable `gaslux-agent-builder.yml` implementation worker. A missing-feature selector chooses at most **one** eligible, curated product task per run. New model inference is skipped when all tasks are done or a candidate branch already exists for the same dev SHA.

The initial two approved tasks are genuine product features in the shared `Installation/WindowsKeyboardLayout.cs`: missing Portuguese (Portugal) `00000816` → `pt` and Brazilian Portuguese `00000416` → `br`. They are intentionally low-risk code changes. Other specialist backend roles (CachyOS, Pop!_OS, Q4OS, Bazzite) are registered but cannot write or create tasks until separately reviewed scope/acceptance tests exist.

## Github Actions job boundaries

1. **Supervisor:** checkout `dev` read-only, run offline tests, identify a missing real feature, deduplicate bot ref. Does not download the model if no work.
2. **Backend developer:** separate Ubuntu job, reusable `@dev` workflow, downloaded SHA-256 checked Ollama and Qwen3.5 9B model. No `GITHUB_TOKEN` passed to the local model, no persisted git credentials. Model proposes exactly one C# mapping line. Reads only the task and bounded source context and produces candidate + report artifact.
3. **Safety:** separate unprivileged runner, loads validation code **from exact `main` commit**, separately fetches live `dev` ref and source content, independently verifies SHA-256, model identity, mission, syntax and byte-exact one-line edit. No generated code executed while holding GitHub write credentials.
4. **Windows WPF acceptance:** separate `windows-2022` runner builds and tests the C# product candidate in a disposable checkout, never a user's Windows drive.
5. **Integrator publisher:** short-lived final job, least-needed `contents:write` and `pull-requests:write`, trusted code from `main`, live `dev` SHA revalidation, exactly one allowlisted C# mapping insertion, temporary branch per task/SHA and **Draft PR only**. No merges or release promotions.

*Security distinction:* successful GitHub Actions tests and automated Draft publication do not constitute independently certified code or verified Windows/Mint installation. GitHub workflows started by a `GITHUB_TOKEN`-created PR may not run automatically; manual/reviewed integration into `dev` remains a separate gate. No API credits, Oracle or Proxmox required, but GitHub Actions minutes/storage/fair-use quotas apply and hourly scheduling is not a hard real-time guarantee.

## Branch ownership

- The scheduled entrypoint must be merged to **`main`** to execute regularly; `schedule` defined only on `dev` does not run. The first merge of this workflow to main also triggers a one-time `push` execution for immediate, observable functional validation.
- The reusable model worker, curated tasks and adversarial tests **were merged into `dev`** as PR #370 (commit `aad7fdb96973a8b8333255778160612ba00764c3`) and the post-merge task-idle regression test fix PR #372 (commit `66c4bb77cdaa8ce5d2c52a34d2fb859742f655cc`). The `main` scheduler references `@dev` and cannot run the builder before that workflow exists there.
- The current `main` bootstrap-only workflow is left untouched. The existing Draft PR #362 is a separate read-only monitor, not this programming-agent scheduler.
- No production installer C# logic is altered by merging this orchestration workflow alone; the protected `main` stable catalog is untouched.
- Auto-merging model PRs, opening writer access to disk/ESP/BCD/WinRE, promoting `main`, or declaring the 136 release acceptance gates complete is not authorized.

## Validation

`python3 -B -m unittest discover -s auto_tests/tests -p test_gaslux_agent_trusted_publish.py -v` runs on the workflow PR itself. The worker has a second offline suite `test_gaslux_agent_implement.py`. A live scheduled run is the final operational acceptance gate: selected role, pinned model, genuine product candidate, independent Safety and Windows build, successful bot-created Draft PR. Until a successful run exists, that end-to-end behavior is **not yet demonstrated**.

Generated-by: GPT-6.


## Windows acceptance across partial GitHub Actions retries — 2026-11-22 UTC

[First main Actions run #45058019123](https://github.com/LMhdez/gaslux/actions/runs/45058019123) chose real Mint keyboard support. In the first attempt the 9B model missed C# punctuation and failed closed. The safe normalization was merged to `dev` via [PR #373](https://github.com/LMhdez/gaslux/pull/373), commit `55a70a90bdde29d0d41d4592de205013ee61bc16`. A **failed-jobs-only rerun** then succeeded in generating real product code and passed independent Safety review, but the Windows acceptance step failed before compilation with `Artifact/source identity mismatch`: the retained Supervisor output referred to old dev SHA `66c4bb77cdaa8ce5d2c52a34d2fb859742f655cc`, while the rerun developer artifact had used updated SHA `55a70a90bdde29d0d41d4592de205013ee61bc16`. No code or PR was published.

This change keeps the fail-closed identity checks and makes Windows acceptance bind to the *actual independently Safety-reviewed worker artifact's source commit*, even on partial failed-job re-runs. The report SHA is validated as 40 lowercase hex, the original source is checked out by that exact commit, and the committed Git blob plus candidate bytes are hashed against the report before compiling the Windows .NET Framework 4.8 installer. The artifact downloads to `RUNNER_TEMP` outside the checkout workspace so checkout cleaning cannot remove it. If dev subsequently advances, the trusted publisher must still deny stale source, preventing stale Draft PRs.

**Status:** change requires exact-head tests, fresh main workflow execution and successful downstream Windows build before claiming the product agent published a Draft PR. The full Windows+Mint installation/boot/uninstall/rollback remains unverified.


## Windows test runner correction — 2026-11-22 UTC

[Native run #45059457613](https://github.com/LMhdez/gaslux/actions/runs/45059457613), main `ea0787eab3f8c6682032d1edb409319ad50d7c04`: real local model implementation and independent Safety **SUCCESS**; Windows source/candidate SHA verification **SUCCESS** and the Visual Studio `msbuild Libertix.sln /restore` job **SUCCESS**. The subsequent `dotnet test Libertix.Tests/Libertix.Tests.csproj --configuration Release --no-restore` **FAILED** because dotnet's own MSBuild invocation rebuilt the .NET Framework 4.8 source and could not resolve `System.Text.Json` references used throughout existing installer source, including `JsonPropertyName` and `JsonSerializerOptions`. That failure does **not** demonstrate an error in the model-generated keyboard line, but it remains a blocked required test gate; publisher correctly SKIPPED, no Draft PR published. The revised Windows step uses `--no-build` to execute MSTest against the restored/prebuilt assemblies generated by successful Visual Studio MSBuild. It does not disable tests or assert a pass before an actual fresh Actions run.

## Safe continuation after unrelated dev commits — 2026-11-22 UTC

[Main Actions run #45060057700](https://github.com/LMhdez/gaslux/actions/runs/45060057700), trusted scheduler `c659de34a0cc6ad1ccc0254bd3f9de526ea1a3e8`, **model SUCCESS, Safety SUCCESS, Windows WPF compilation SUCCESS, MSTest SUCCESS**, yet **publisher FAIL_CLOSED** before any PR with `dev advanced: candidate is stale`. The candidate was created from `dev@55a70a90bdde29d0d41d4592de205013ee61bc16`, while other agents merged separate read-only destination contracts (#337) into `dev@c97cef409c39f6d488d9ec0722b3cfa845685826`.

The guard was correct but prevents forward progress in a busy multi-agent repository. This update adds a **strictly bounded source-identical rebase** that reuses the already tested one-line C# candidate only if:

- The old dev is a proven ancestor of current dev (compare `ahead`, zero behind, at most 64 commits and 60 changed files).
- Every intervening path is documentation, non-runtime `auto_tests` or an unrelated CI workflow. Any actual Windows product code, project/solution/build, installer, boot, disk, recovery, release, or agent worker/publisher code change **fails closed**.
- The exact candidate file `Installation/WindowsKeyboardLayout.cs` still has the **same SHA-256 bytes** at both refs. Both are fetched via authenticated GitHub API, and the source is rehashed immediately before writing.
- The trusted publisher independently checks the model candidate against the original source exactly as before and then creates a unique bot branch from the **current approved `dev` SHA**; the role-specific Integrator subsequently verifies that new branch's direct parent, exact diff and Windows acceptance evidence.
- If any of the conditions fail, the current attempt is rejected and the next hourly run must produce a fresh candidate. This is **not** approval to rebase arbitrary generated code or to bypass a Windows build after product changes.

This change requires exact-head contract tests and a real `main` workflow run. It does not assert successful PR publication before CI observes it. The autonomous task limit remains two narrowly curated keyboard-mapping features. No physical disk or release authority is affected.



## Bot-created PR CI: scoped GitHub App publication (2026-11-24)

GitHub's current default `GITHUB_TOKEN` behavior creates `pull_request` checks in `action_required` when an Actions job publishes a PR. That is a platform approval requirement, **not** a passed CI gate. The two **existing** trusted publisher jobs now support optional GitHub App installation-token publication: `gaslux-agent-feature-factory.yml` (`publish_draft`) and `gaslux-agent-clock.yml` (`integrator_publisher`). A token generated from the App identity lets future PR workflows start normally, without a per-PR approval click. The change does not add or duplicate workflows, does not change Qwen/model/safety or backend code, and does not change Integrator's required technical Safety gates.

**One-time repository-owner setup (required before the new mode works):**

1. Register a **private GitHub App**, install it on **only `LMhdez/gaslux`**, and grant only repository `Contents: Read and write` and `Pull requests: Read and write` (`Metadata: Read` is mandatory by GitHub). **Do not** grant Actions write, administration, workflow, secrets, or any other repository permissions. Set webhooks to inactive if no webhook receiver is needed.
2. Create a GitHub **Environment** named `gaslux-main-publisher` at [Repository → Settings → Environments](https://github.com/LMhdez/gaslux/settings/environments). Under **Deployment branches and tags**, select **Selected branches and tags** and add **exactly `main`** (no wildcards or other patterns). Do **not** enable required reviewers: this environment should be branch-protected without a per-run human approval. Verify these controls are available for the repository plan/visibility before proceeding. Both publisher jobs declare `environment: gaslux-main-publisher`; a YAML `if` is not a substitute for the GitHub-enforced environment restriction.
3. Generate the GitHub App private key in App settings. Under **this Environment → Environment secrets** store its complete PEM as `GASLUX_PUBLISH_APP_PRIVATE_KEY` (no new global secret). **After confirming the environment secret is saved and branch restriction is `main` only, delete the previous repository-level Actions secret with the same name**: a repository-wide key remains accessible to workflows on other branches even if the publisher jobs declare an environment. Never commit or disclose the PEM.
4. Set repository **Actions variable** `GASLUX_PUBLISH_APP_CLIENT_ID` to the App client ID (not an installation ID). Keep `GASLUX_AUTONOMY_PAUSED` and all safety restrictions unchanged.
5. The next normal Factory or Clock publication, after this change has passed independent Safety/CI, after the environment restriction and repository-secret deletion are independently confirmed, and been integrated in **`main`**, mints an ephemeral repository-scoped installation token via the pinned `actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc` (v3.4.0). The App token reaches **only** the trusted `publish` command in the final publisher job; the model, untrusted product checkout, Safety and tests never receive the App key. The short-lived token is revoked by the Action after the job.
6. Confirm on a **new** bot PR that the actor is the configured GitHub App and the normal required PR checks actually run and finish, not `action_required`. The change does not retroactively start checks for already-created PRs (#395/#396); those still need the GitHub UI's normal one-time approval or a separately authorized new reviewable change.

**F-397-01 branch isolation:** both publisher jobs and the Clock's supervisor require the trusted `LMhdez/gaslux` repository and `refs/heads/main` **before** any environment access or App token mint. The GitHub Environment must independently enforce deployments from `main` alone, even if a malicious non-main branch edits its own workflow. A repo-wide App private-key secret must not remain. These configuration properties cannot be inferred from a successful contract-only PR CI run; repository-owner confirmation and independent Safety review remain mandatory. A non-main `workflow_dispatch` is denied, and a missing/invalid Environment key with the App client ID configured causes the token action to fail, blocking publication.

**Compatibility / fail-closed limits:** if the App client ID variable is absent, publication continues via the existing `GITHUB_TOKEN` and emits a warning; PR checks will continue to require manual approval. If the App client ID is set but the key is missing, invalid or the App is not installed for this repository, the publisher fails rather than silently using the weaker identity. Missing CI, independent Safety or required backend review always blocks integration. No new auto-merge, VM-install, physical-disk, production installer or stable authority is introduced.

Reference: [GitHub `GITHUB_TOKEN` event behavior](https://docs.github.com/en/actions/concepts/security/github_token) and [GitHub App authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app).

## Experimental dev autonomy · GASLUX-AUTONOMY-UNLOCK-01

The scheduled CLOCK on the protected default branch runs a read-only Lifecycle
inventory. The Integrator processes candidates whose CI finished on previous
ticks. The Factory then replays the next applicable historical change and
uses the existing Publisher App to open its dev PR. New PRs receive native
`pull_request` checks. Native strict branch protection and the exact head
passed to the merge API govern the merge. GitHub closes a merged PR.

When a candidate's named CI workflow finishes, the same CLOCK can wake
immediately. It runs the trusted `main` checkout and re-reads the candidate
and required jobs from GitHub. It takes no code or artifacts from the
triggering workflow. The scheduled run remains available if an event is delayed.

The Integrator reads runs from the four expected Actions workflows. It
matches the PR event, repository, branch and head SHA and requires the run
to have started after the PR was created. GitHub's `pull_requests` list
reports open associations, so an empty list does not discard an otherwise
matching run. The Integrator still checks that the replay has the current
`dev` parent and GitHub enforces the required checks at merge time.

The initial demonstration used Gaslux #444 (Q4OS Debian 13 SquashFS validation)
and #440 (CachyOS read-only preflight and target evidence). Each discovered recipe is
pinned to an immutable source commit. The Factory compares the affected blobs
with the historical base. An unrelated dev advance permits a fresh replay on
a new ref. If part of the recipe is already present, the Factory replays only
the paths that still match their historical preimages. Conflicting edits
require an updated recipe. A failed or skipped
job makes that candidate ineligible. Subsequent ticks inspect remaining
recipes. The Integrator only closes obsolete bot replays once the full delta
is already present in dev and the obsolete PR has no comments or reviews.
Historical source PRs retain their evidence and discussions.

Deployment uses public standard hosted Actions runners. The Publisher App
gets a repository-scoped installation token from the existing
`gaslux-main-publisher` environment, whose branch policy is restricted to
`main`. The Integrator uses the Actions job token with contents and pull
requests write access and Actions read access. Candidate code runs in
read-only CI, separate from credentialed jobs.

### Activation

1. Keep the existing production flags paused and set or verify
   `GASLUX_PRODUCTION_MERGE_ENABLED=false`. The experimental clock only accepts
   that explicit value. Leave `GASLUX_DEV_AUTONOMY_ENABLED` unset or false until
   the remaining steps are verified.
2. In [ruleset 28107915](https://github.com/LMhdez/gaslux/settings/rules/28107915),
   retain the exact `refs/heads/dev` target, the active ruleset, PR requirement,
   deletion protection, force-push protection, strict up-to-date CI and source
   app ID `15368` for GitHub Actions checks. Set the required approval count
   to zero and turn off last-push, code-owner and named-reviewer requirements.
   Remove `gaslux-dev/safety-v1` and `gaslux-dev/owner-v1` from the dev required
   checks. The final set must contain all five contexts below.
3. Integrate the dev CI bootstrap through this ruleset. Confirm its five
   technical checks are present and successful on its exact PR head before
   applying the settings. Keep the production rulesets and environments
   in force. Install the clock definition through the normal protected
   infrastructure-only change process for `main` so cron can load it.
4. Verify the existing Publisher App installation has access to
   `LMhdez/gaslux` with Contents write and Pull requests write. Verify its
   configured client ID and environment key through the existing configuration.
   Enable `GASLUX_DEV_AUTONOMY_ENABLED=true`. The next scheduled tick will
   publish a candidate once the technical-only dev ruleset is visible and
   the source preimage matches. The following tick processes completed CI.

Required GitHub Actions contexts on dev:

- `evidence-python`
- `evidence-powershell`
- `Windows recovery evidence rules (fixtures only)`
- `gaslux-dev-offline`
- `windows-wpf-build`

Success evidence is the Factory run and PR link, exact-head CI jobs, and a
later Integrator run identifying the merged commit and closed PR. Record
two successful cycles and a failing candidate that remains outside dev.
This path provides deterministic replay of the bounded queue. New tasks,
conflict repair and unrelated historical PR reconciliation still require
curating and testing the corresponding recipes.

Lifecycle reports reuse leads for all six distributions after the initial
demonstration. The active queue comes from discovery and existing PR records.
It reads the existing Gaslux history and dependency
inventories, alongside commit-pinned public Libertix, Hop, fork and native
upstream references in `GASLUX_BACKEND_REUSE_INVENTORY.json`. These reports
identify sources for review. Factory submits only paths whose historical
preimages and reviewed postimages meet the replay contract.

Lifecycle discovers same-repository PRs by the repository owner containing
capability diagnostics or a standalone Python diagnostic and its matching
test. It checks the merge base, Git blob identities, unchanged license and
allowed dependencies. Existing capability dispatch is preserved. Factory can
register a standalone test in the mandatory offline job as part of the same
candidate. The source PR, exact head and base are reflected in the
replay branch, so the existing PRs and refs carry the retry state across runs.
A source can be replayed on up to three distinct bases while those refs are
retained. A failed gate records the workflow run, attempt and verdict in the
Integrator log. The Integrator closes an undiscussed historical PR only after
the exact original head and the complete landed delta are rechecked.
External and broader changes remain available as discovery leads.

On a scheduled tick Lifecycle compares one public source with the immutable
snapshot in the existing inventory. It records exact commits, changed blob
IDs and a stable delta digest. The repository license evidence must match a
regular file in the exact source tree. Public source discovery uses no
Publisher credential and reports missing, diverged or incomplete data.
File-level license compatibility and adaptation are separate requirements
before an external patch can enter the publication queue.

### GASLUX-AUTONOMY-COMPLETE-02 extensions

1. **Deterministic conflict resolution (`gaslux_conflict_resolver.py`):** When `dev`
   diverges on a non-writer replay path, the autonomy engine applies fail-closed
   resolution using Python AST top-level append-merge, `gaslux-dev-autonomy-ci.yml`
   test-list union, and sandboxed `git merge-file` under `prlimit`, rejecting
   protected paths, diverged symbols, or non-false authority literals.
2. **Deterministic CI failure repair (`gaslux_ci_repair.py`):** For eligible
   Publisher PRs the Factory checks the original base and uses annotations
   from the exact failed check attempt to propose bounded, narrowly scoped
   repairs. A repair runs the same required checks as any other dev candidate.
3. **Verified upstream import (`gaslux_upstream_importer.py`):** The Factory
   considers pinned Libertix and Hop artifacts and public deltas. Publication
   requires a complete eligible delta, a mandatory offline fixture, matching
   file-level SPDX declarations and the verified source license notice.
   Other artifacts remain leads in the existing inventory.
4. **Historical PR reconciliation (`gaslux_dev_reuse_queue.py`, `gaslux_agent_reconcile.py`):**
   The Integrator uses the original head and the landed file identities to
   confirm equivalence. Discussions and reviews keep historical sources open.
   Production remains disabled through `GASLUX_PRODUCTION_MERGE_ENABLED=false`.

### Validação local prioritária — 7 de dezembro de 2026

O ensaio 47921684961 completou sete de nove chamadas Qwen, mas o proxy registou dois `UPSTREAM_BODY_TIMEOUT` e o candidato permaneceu `idle`. O perfil local passa a ter limite de 420 s por chamada, relay de 480 s e sessão até 1200 s (orçamento local total de 1260 s). O broker inclui um excerto upstream limitado na inspeção inicial; a seleção exclui scripts de CI, build, localização e testes como fonte de implementação. Os relatórios acrescentam apenas os tamanhos das mensagens, sem conteúdo. Nenhum gate de aceitação foi removido.

A execução normal usa Qwen por defeito. A variável `GASLUX_CLOUD_INFERENCE_ENABLED=true` é necessária para usar cloud em `main`; até lá as chaves permanecem inativas. Ensaios locais usam `gaslux-dev-local-probe`, ambiente sem segredos, separado de `gaslux-dev-inference` (restrito a main). O CLOCK executa um ensaio Q4OS real, sem publicação, na PR da branch `feat/gaslux-opencode-multimodel`. O resultado só passa com candidato aceite, testes reais e revalidação dos mesmos bytes. O modo manual `role=opencode-probe`, `probe_provider=local` continua disponível para qualquer lacuna descoberta.

### Correção do transporte local — 7 de dezembro de 2026

O ensaio 47927881173 terminou em `CLI_TIMEOUT` com cinco respostas de oito, duas falhas `CLIENT_DELIVERY`, um `UPSTREAM_BODY_TIMEOUT` e pedidos repetidos de 20 030 bytes. O código de OpenCode v1.19.6 (`packages/opencode/src/provider/provider.ts`, `timeoutFetch`) confirma o default de 300 000 ms para cabeçalhos e chunks, inferior ao limite de 420 s do proxy que retém as respostas até validar a sua conclusão. O perfil local configura agora `headerTimeout`, `chunkTimeout` e `timeout` a 460 000 ms, inferiores ao relay de 480 s. Conserva a validação de EOF, Content-Length e terminal SSE; não entrega respostas incompletas como sucesso. O histórico local preserva instruções, argumentos e resultados únicos, omitindo raciocínio anterior e substituindo resultados exatamente duplicados por uma referência à primeira ocorrência. `replace_candidates` permite até três edições de ficheiros distintos num único pedido atómico, com as mesmas preimagens, escopo, limite total e validação independente dos bytes. A execução real continua obrigatória; não há ativação cloud.

### Ciclo compacto local — 7 de dezembro de 2026

O ensaio 47937781698 confirmou oito respostas completas de nove, carregamento nativo da skill, edição real e duas chamadas de testes. Não houve `CLIENT_DELIVERY`; a última inferência excedeu o orçamento e o candidato foi rejeitado. O agente fez uma edição individual e tentou reparar uma tarefa que exigia três ficheiros. O perfil Qwen passa a expor apenas inspeção, leitura, pesquisa e edição em lote. A inspeção executa o baseline RED pelo controlador, e cada lote executa os testes reais nos bytes atualizados. O primeiro lote deve conter todos os ficheiros necessários; reparações podem tocar apenas nos afetados. O journal liga os resultados dos testes à revisão exata e o controlador mantém a reexecução independente. O agente de títulos do OpenCode 1.19.6 é desativado apenas no perfil local (`agent.title.disable`), eliminando inferência sem valor funcional. Os limites de tempo e o modelo permanecem inalterados. Os testes de regressão verificam rejeição de lote incompleto, testemunhos RED/PASS, rejeição de revisão adulterada e permissões. A prova real continua obrigatória.

### Staged CPU profile — 2026-12-07

Run 47943362299 rejected the local candidate: three completed responses from five, two upstream body timeouts, three broker journal files, no candidate. Forcing a three-file edit in a single model response proved too expensive for CPU inference. The new local profile uses a short numbered file/version handle bound by the broker to the exact observed SHA and unique text anchor. It retains all three required files, tests only the complete staged revision (plus the initial missing-capability check), and independently reruns the same bytes. Incomplete edits cannot be published; the old standalone edit/batch tools are not exposed in this local profile. The output cap is 1024 tokens per small edit, with no change to the session deadline, model digest, or isolation. Native matching upstream repositories precede generic forks; VM scripts are excluded from product source selection, not from existing VM lab import recipes. Safe fixed test verdicts are retained even on inference failure. The actual Q4OS probe remains mandatory, with cloud disabled.

The pinned Calamares commit uses REUSE-style LICENSES files rather than a root LICENSE. The production-source selector verifies a single compatible GPL-3.0 SPDX identifier, exact source blob, matching exact license blob, and public repository identity. The notice rechecks these bindings and preserves file attribution. This does not authorize raw imports or infer a repository-wide license. For the Q4OS preflight, the native bootloader module takes precedence over unrelated initramfs/VM scripts. The compact Python excerpt starts at the first function instead of spending its entire budget on copyright headers. Run 47947788018 exposed the missing file-license support and correctly refused generation; the subsequent regression must exercise the actual Q4OS task.

### Ollama output-cap compatibility — 2026-12-08

Run 47948265178 reached native inference but failed: five of seven requests completed, two body timeouts, no accepted candidate. The pinned Ollama v0.40.17 source (`openai/openai.go`, `ChatCompletionRequest` and `FromChatRequest`) declares `max_tokens`, which maps to `num_predict`, but not `max_completion_tokens`. The proxy previously admitted either name and did not translate the latter. The local HTTP boundary now validates both names against the existing cap, forwards only `max_tokens` with the smaller requested limit (or the cap when omitted), requests documented streaming usage, and records only numeric token counts and the actual forwarded cap. The cloud request contract and isolation are unchanged. This corrects a verified API incompatibility; the prior run did not record the outgoing token-limit field, so whether it caused that run's timeouts must be established by the new real probe. No timeout or safety gate is relaxed.

### CPU budget correction — 2026-12-08

Run 48017298101 at b380c4cc completed four of six local requests, with two body timeouts. One 919-token completion took 347.35s; the failed request consumed 466.46s, and the 1200s CLI session ended before a complete candidate. The same Q4OS task, model digest, 1024-token output cap, 16-call cap, six-edit cap and independent tests are retained. The local request is now bounded to 650s, client to 700s, relay to 730s, local development session to 2400s and overall generator budget to 2460s. Historical sessions remain capped at 1200s. The generator job accommodates bounded installation and optional cloud fallback, with an 80-minute hard limit. A denied local timeout makes the session ineligible for acceptance as before; repeated inference is now suppressed after that failure. Partial journal telemetry records only approved operation names. The real Q4OS candidate remains the acceptance criterion, not the longer timeout or the contract tests.

### Native exact-dev development — 2026-12-08

Run 48026185985 completed all five model requests without a timeout, but only inspected/read files and exhausted its output without an edit. The local route now uses OpenCode's native read/grep/glob/edit/write and exact unittest command, not the artificial stage_file/inspect_task MCP cycle. It receives a disposable exact-dev archive and pinned upstream evidence, no checkout or credentials. Bubblewrap, a child Landlock ABI >=4 rule set, fixed model proxy and existing resource limits remain mandatory. Native tool events and scratch diffs are untrusted; the independent controller rejects deletion, out-of-scope paths, special files, links and mode changes, and tests the approved exact bytes in a fresh sandbox. The Q4OS proof now has a functional goal: validate root partition UUID metadata using Calamares' native get_uuid semantics, without implying ISO binding, payload verification or installation authority. A fixed controller-owned contract must be absent on baseline and pass on candidate; generated unittest tests must also pass. The existing Publisher/Integrator and technical checks are unchanged. Only the local route is switched; cloud remains disabled. No candidate accepted until actual hosted evidence.


### Prioridade de reconciliação — 11 de dezembro de 2026 (proposta)

O inventário observou 95 PRs abertas antes de duas reconciliações manuais
(#439 substituída pela #460; #499 duplicada da #493). Estas operações não
demonstram autonomia. O CLOCK utilizava Factory/Integrator em
`--generated-only`, ignorando a fila histórica para publicação e
privilegiando novas lacunas.

A proposta aplica contrapressão estrita à geração normal: a Lifecycle
comunica a existência de qualquer PR de produto aberta do próprio
repositório (dev ou cadeia histórica; main de infraestrutura excluído).
Sem confirmação explícita de fila vazia, o planner não inicia inferência
nova; o Factory revalida o inventário completo antes de admitir artefactos.
Os candidatos existentes são considerados por ordem crescente de número
no Safety e Integrator, sem alterar a elegibilidade, os validadores, as
permissões, a aprovação independente ou a exigência de CI no HEAD exato.
Os probes sem publicação permanecem disponíveis.

Esta é uma correção da inversão de prioridades e prevenção de novo passivo,
não uma nova autorização para o replay/merge histórico. As PRs bloqueadas
que não cabem nos contratos independentes atuais continuam a exigir uma
via de recuperação validada; a fila não é declarada resolvida e nenhuma
proposta é fechada por simples antiguidade ou ausência de progresso.


### Recuperação ativa limitada e métricas — 11 de dezembro de 2026 (proposta)

O Factory e o Integrator inventariam a fila completa, incluindo cadeias
históricas, e percorrem lotes rotativos de seis propostas. Sem abrir uma
nova via de autorização, o Factory recupera apenas adições exatas de um
diagnóstico offline com o teste correspondente, origem de um commit,
licença e ancestralidade verificadas (ou predecessor encerrado com merge
comprovado no dev). A política de admissão independente existente continua
a ser reaplicada ao candidato publicado; CI exato e Safety são obrigatórios.
Não são descartados ficheiros de workflow para construir uma falsa
equivalência. O Integrator pode fechar uma fonte sem discussão nem filhos
abertos quando a totalidade do seu delta já está presente no dev, após
nova leitura do HEAD, inventário e base. Nenhuma branch é eliminada.

Falhas de candidatos existentes são investigadas pela CI exata, com
identificadores de execução/tentativa e categorias limitadas no relatório;
logs não são encaminhados ao modelo nem tratados como instruções.
Falhas desconhecidas permanecem pendentes: não existe ainda reparação
genérica verificada nem migração automática de checkpoints arbitrários.
A métrica por ciclo compara a lista de PRs abertas antes do Integrator e
depois do Factory, distingue entradas novas e saídas e reporta redução
líquida; não atribui automaticamente as saídas à automação.


Para predecessores ainda abertos, a equivalência exige a cadeia de origem
verificada e a presença de cada ficheiro do delta completo no dev, incluindo
modo e identidade do blob. Uma referência de branch ou ausência de conflitos
não é prova. Ciclos, deriva, ambiguidade e profundidade superior ao limite
de oito recusam recuperação. Uma tentativa de escrita com resposta
indeterminada interrompe o ciclo, sem abrir outra proposta.


Os jobs existentes publicam os artefactos JSONL gaslux-backlog-integrator
e gaslux-backlog-factory (retenção de 14 dias). Estes contêm eventos do
controlador sobre publicação, integração, fecho, bloqueios, investigação
de CI e redução líquida. Não contêm logs brutos nem código de candidatos.
O resumo diferencia saída observada da fila e ação atribuída ao agente;
uma falha de medição fica explícita, não é contabilizada como progresso.


A recuperação proposta também admite intervalos históricos lineares de até
32 commits, com prova de todos os pais, origem e HEAD, contagem integral
e delta de árvores completo. Históricos com merges, lacunas ou deriva são
recusados. O Safety reconstitui a origem do replay no dev atual em vez
de confiar no resultado do Factory. O contrato de código offline, a
identidade do Publisher, os testes executados no HEAD e a revisão
independente continuam obrigatórios.


### Compatibilidade de transporte e diagnóstico de falhas inéditas — proposta

A cache pode recuperar o último artefacto do mesmo task/stage/base quando
o hash de transporte muda. O controller continua a exigir binding integral,
incluindo prefixo, modelo, upstream e contrato. A transição de controller
proposta admite exclusivamente o digest anterior 3f2623992b06bea1da555f1268bdff73b4a3e2bee243352cae1258d293749d6a,
para tarefas de metadados já registadas e etapas intermédias, com todos os
outros campos idênticos. Os oráculos atuais são executados novamente antes
de regravar o binding; testes finais nunca são reutilizados. Não existe
aceitação por wildcard ou migração de bases arbitrárias.

Um processo unittest terminado com erro positivo e sem categoria reconhecida
gera TEST_UNCLASSIFIED, não PASS. A orientação fixa reconstrói o ficheiro
de testes a partir do contrato, sem aceitar conteúdo do log como instrução
nem reduzir as asserções. Os limites de tentativas, isolamento e os
oráculos continuam inalterados. A prova real de convergência continua
necessária.


### Reconciliação exata e prioridade das dependências — proposta

O Integrator identifica duplicados do Publisher por SHA da árvore Git
completa, pai único idêntico e base idêntica. Mantém a proposta canónica
mais antiga aberta; só fecha uma cópia sem discussão, revisão, hold ou
dependências abertas, depois de revalidar o inventário e os HEADs. Não
transfere aprovações, não altera nem elimina branches e não declara o
trabalho integrado. O registo inclui os dois HEADs e a árvore exata.
A seleção de recuperação visita primeiro o predecessor raiz verificável
de cada elemento do lote rotativo, com limite de oito níveis e no máximo
doze elementos por ciclo, sem conceder autoridade a uma referência de
branch. Continua a aplicar-se a admissão independente existente.


A via de reparação na mesma PR fica limitada a uma revisão adicional de
testes de metadados registados, sobre a base dev exata. Corrige o binding
do helper explicitamente previsto no contrato e normaliza formatação,
conservando todas as restantes asserções e nós AST. Factory exige CI
falhada, proposta aberta sem reviews/holds/dependentes e revalida o alvo
antes de um avanço fast-forward. Safety e Integrator reconstituem a
transformação determinística dos bytes anteriores; a nova CI e aprovação
no HEAD novo são obrigatórias. Não cria PR, não muda produto ou workflow,
não permite uma segunda reparação e não altera permissões. Planos antigos
que produzam a mesma árvore da proposta falhada são descartados. Erros
sem esta correção comprovável continuam classificados para investigação.


### Métricas nos ciclos acionados pela CI — proposta

O Integrator captura o inventário inicial antes de qualquer ação, também
nos ciclos workflow_run em que Lifecycle delega o inventário. Regista no
final o intervalo do Integrator, inclusive perante erro, e fornece o
snapshot ao Factory para medir o ciclo completo quando este é executado.
O total inclui propostas de forks; a fila de trabalho permanece restrita
ao próprio repositório. Medição ausente não equivale a progresso nulo.
Os resultados distinguem contagem observada de ações comprovadas.


### Recuperação perante avanço de dev — proposta, 11 de dezembro de 2026

O Factory pode avançar a branch de um candidato registado ou replay
offline exato, aberto e ainda sem revisão, usando um commit com dois
pais (HEAD anterior e dev atual). Exige ancestralidade de dev, licença
idêntica, preimagens idênticas e preservação integral do delta. Não
resolve conflitos por aproximação, não abre nova PR nem faz force-push.
A cadeia de no máximo três avanços é verificada desde a base inscrita
na branch; Safety e Integrator reconstituem a prova sobre árvores
imutáveis e exigem o mesmo contrato de âmbito, CI exata e nova aprovação.
Uma reparação anterior fora desta cadeia, revisão, dependência ou
conflito bloqueia o avanço.

O replay histórico pode recuperar o delta remanescente somente quando
todos os caminhos omitidos já têm precisamente os bytes, modo e tipo
do resultado histórico em dev. Um workflow único ou divergente não
é omitido; continua a impedir a admissão. Safety volta a calcular
o mesmo delta a partir da fonte histórica, sem aceitar a declaração
do Factory como prova.


### Compatibilidade de propostas intermédias e reparação sintática

As caches novas incluem um digest canónico das referências efetivas
da tarefa (preimagens de fonte disponíveis e upstream). Se base ou
controller mudarem, o ficheiro antigo só pode fornecer bytes não
confiáveis de uma etapa 1/2 da mesma tarefa registada, com todos os
restantes campos do binding e referências exatamente iguais. O
controller executa as validações estáticas e os oráculos atuais antes
de regravar o checkpoint. O resultado de uma antiga validação nunca
é importado; a etapa final continua obrigatória e sem cache. Caches
legadas sem digest de contexto só seguem as migrações explícitas
na mesma base. O transporte pode encontrar a última cache da mesma
tarefa e etapa; não concede compatibilidade por si.

Uma proposta sintaticamente inválida recebe um diagnóstico fixo
STAGE_SYNTAX/TEST_SYNTAX, preservando o prefixo aceite e tentando
reconstruir exclusivamente o ficheiro da etapa dentro dos limites
existentes. Não se executam os bytes inválidos. Violações de âmbito,
infraestrutura ou isolamento não são convertidas em sucesso nem
automaticamente aceites como reparações.


### Investigação isolada de falhas de CI em candidatos registados

Em ciclos agendados, quando não integrou ou reconciliou um candidato,
o Integrator pode encaminhar uma proposta de metadados registada,
aberta, sem revisão impeditiva e com falha de CI no HEAD exato. O
planner, mesmo com passivo, admite no máximo uma lane local para
essa proposta; não cria tarefas de funcionalidades novas. A lane
recebe somente PR, HEAD, base, task, branch e categoria fixa de erro.
O generator confirma a referência Git e o âmbito independente,
revalida os bytes do adapter e consumer existentes e executa apenas
a etapa de testes em isolamento com diagnóstico de reparação.
Nenhum segredo de publicação ou log bruto é enviado ao modelo.

O resultado contém uma proposta de teste apenas se os bytes do
produto ficaram idênticos e os testes e oráculos atuais passaram.
O esquema gaslux-backlog-investigation-v1 e o caminho de artefacto
distinto impedem que o resultado entre no Factory de publicação.
Reparações determinísticas admitidas seguem a via in-place existente;
propostas novas de correção ficam disponíveis para revisão independente,
sem autorização implícita de alterar asserções. Falhas de produto,
candidatos históricos fora dos contratos e erros de infraestrutura
continuam bloqueados. Nenhuma aprovação ou convergência operacional
é inferida deste mecanismo.


A ordenação inclui os predecessores intermédios e a origem exata de
cada replay do Publisher, até 18 elementos distintos por ciclo. Uma
proposta da mesma origem e HEAD já aberta noutra base impede publicação
paralela; tenta-se recuperar o candidato existente. Não se interpreta
uma relação de dependência como autorização para integrar.


### P0: distinção entre recuperação, integração e fecho (11 dezembro 2026)

A reconciliação do CLOCK em modo generated-only deixa de usar o
encerramento legado de replays por fonte rejeitada ou equivalência
parcial de registo na CI. A auditoria compara a árvore completa do
HEAD com a origem imutável, incluindo alterações de workflow e modos
de ficheiros. Cada caminho é classificado como presente, pendente
ou divergente. Somente replays integralmente presentes em dev,
sem revisão, comentários, hold ou dependentes (incluindo forks),
podem seguir o encerramento já autorizado. A prova de origem,
o HEAD e o inventário são novamente verificados antes da operação.
Qualquer resposta ambígua interrompe o ciclo.

As métricas identificam separadamente PRs integradas, encerradas
sem merge e reabertas ou não verificáveis. A observação da redução
líquida não demonstra autoria da automação. A investigação existente
não depende da descoberta de novas funcionalidades; a respetiva
admissão e limites de âmbito mantêm-se. Esta auditoria é evidência,
não uma nova autorização para executar código de candidatos,
alterar workflows ou alargar os contratos independentes.

Inspeção da fila em dev 2ba4216e7f891e2118da09cc0b78dc4067326a85:
os dez replays abertos (#487, #490–#493, #500, #501, #507–#509)
contêm mudanças pendentes. Não devem ser encerrados por redundância.
As fontes #388, #365 e #317 também têm alterações de workflow que
não coincidem integralmente com dev; não constituem prova de
equivalência total. A recuperação de propostas fora do âmbito
admitido continua dependente de revisão independente.


### 12 de dezembro de 2026 — resolução proposta SAFETY-538-01/02

Esta secção substitui as autorizações de escrita propostas nas secções
anteriores; o histórico permanece para rastreabilidade.

**SAFETY-538-01.** O finding em #538 (7635234628) identifica o ruleset
28200894 com restrição de atualização e sem bypass do Publisher.
O controlador consulta as regras efetivas da branch usando
GET /rules/branches/{branch} sem cache. Restrição, resposta inválida,
403/indisponibilidade ou ausência de restrição visível não constituem
autorização. A via in-place é removida: não cria objetos Git para uma
reparação, não atualiza referências e não utiliza uma identidade
alternativa. Os dois planners calculam o delta integral esperado para
uma eventual substituição imutável, publicam evidência estruturada
associada ao PR/HEAD/base e preservam a PR original. A substituição
não é publicada nem admitida automaticamente; exige uma solução
imutável separadamente revista, com CI e Safety no novo HEAD.
A publicação imutável já admitida de origens sem replay pendente
continua disponível; não se multiplica o trabalho existente.
A admissão de candidatos volta a exigir pai único dev exato,
sem exceções de reparação append-only ou avanço com dois pais.
Não se alteram permissões, bypass, credenciais ou workflows.

**SAFETY-538-02.** A API REST Update a pull request permite state=closed
mas não disponibiliza uma precondição composta de HEAD/base/reviews/
holds/dependentes. A leitura seguida de PATCH não é uma transação;
nem uma observação posterior prova a autorização do fecho.
Referência: https://docs.github.com/en/rest/pulls/pulls#update-a-pull-request
As três vias de reconciliação novas do CLOCK passam exclusivamente
a recomendações de revisão, sem PATCH de fecho nem eliminação de refs.
A prova de árvore completa, revisão e inventário continua exigida.
Uma leitura final classifica open_review_only, observed_drift,
ambiguous_readback ou observed_closed_exact. O último estado significa
apenas fecho sem merge observado de uma identidade exata, nunca
confirmação de autorização ou autoria. A recomendação não termina o
ciclo como recuperação concluída; o Integrator pode continuar a
avaliar os candidatos já admitidos pelo contrato de merge existente.
As métricas não contabilizam recomendações como redução real.
Não existe fallback de fecho automático, nem repetição de uma
mutação indeterminada.

Os caminhos legados fora de generated-only são tratados separadamente
na revisão de arquitetura: não são ativados por este trabalho.
A correção remove as operações sem autoridade dos três caminhos
novos, não demonstra recuperação in-place nem resolução autónoma
de toda a fila. A aceitação final depende da revisão independente
do novo HEAD e de evidência operacional após integração autorizada.
