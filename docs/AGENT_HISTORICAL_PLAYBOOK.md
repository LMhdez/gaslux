# Gaslux — histórico técnico e manual operacional dos agentes

> Revisão: 2026-11-22 UTC. **Este documento é um índice histórico e um procedimento de trabalho, não um certificado de estabilidade.** As referências de PR, HEAD, CI e integração mudam rapidamente; consultar novamente o GitHub antes de agir. A política executável e de segurança continua em [AGENTS.md](../AGENTS.md), [AI_POLICY.md](../AI_POLICY.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](../CONTRIBUTING.md) e nos schemas.

## Reconciliação Safety — 24-12-2026 UTC

O `dev` histórico `71072014bbda0720664cf155f47f75a7e29b6704` é o merge da [#327](https://github.com/LMhdez/gaslux/pull/327), posterior ao merge da [#335](https://github.com/LMhdez/gaslux/pull/335) em `556345e86db9e26beb3e0c84fef3abd232c0923f` e anterior ao merge da [#317](https://github.com/LMhdez/gaslux/pull/317). O `dev` observado às 14:30 UTC é `40436377e11b5f5f6cc436e774319204e26bf88f`. Não tratar #335 ou #327 como propostas pendentes. A #335 preserva a análise offline do BCD: 682 offsets comuns não provam valores, autoria ou causa comuns, e os hashes finais diferem. A #327 testa o gate #267 sem writer; as lacunas de destino, FD, checkpoint e origem guest são deteções de interfaces ausentes, não DENY operacional. Os documentos [BCD](CACHY_BCD_682_INDEPENDENT_RCA.md) e [BZD-DEST-01](BZD_DEST_01_MISSING_SHARED_CONTRACT.md) descrevem os limites; ler «proposal» neste último como proveniência histórica.

Os resultados exatos e respetivos limites constam do [índice CI/VM](CI_VM_EVIDENCE_INDEX.md). Nenhum destes merges prova recuperação Windows, dual boot, rollback ou autorização de escrita.

### Findings de revisão abertos — 24-12-2026 UTC

- [#358, comentário 8033066443](https://github.com/LMhdez/gaslux/pull/358#issuecomment-8033066443), HEAD `f59b1837c6ab9385efa33cd29ff5724b93ccb71e`: o writer UEFI de laboratório aceita dispositivos root/ESP com verificações de filesystem e UUID do plano, mas não prova que sejam exclusivamente armazenamento privado descartável antes de `grub-install`. O parecer bloqueia execução/integração até estabelecer independentemente a fronteira ou desativar o writer, e exige reconciliar a stack #279/#263 e rever o diff cumulativo.
- [#351, comentário 8033066509](https://github.com/LMhdez/gaslux/pull/351#issuecomment-8033066509), HEAD `be3bda9eda2598cff8943af48580112e5922cd7e`: o hash da ISO e a montagem inspecionada não estão vinculados independentemente, e a verificação de `ro` por substring pode aceitar `errors=remount-ro`. O parecer exige tokens exatos, vínculo ao backing da ISO medida e revisão/testes no HEAD corrigido, além de reconciliar a stack divergente de `dev`.

Ambas as PRs estavam open draft na observação; CI offline ou readback histórico não resolve estes bloqueios nem comprova instalação, dual boot ou rollback.

**Pop!_OS, 24-12-2026:** [#291](https://github.com/LMhdez/gaslux/pull/291), [#293](https://github.com/LMhdez/gaslux/pull/293), [#296](https://github.com/LMhdez/gaslux/pull/296) e [#298](https://github.com/LMhdez/gaslux/pull/298) não estão comprovadas como redundantes ou seguras de encerrar; #298 tem dependência ativa [#324](https://github.com/LMhdez/gaslux/pull/324). Segundo a [revisão #353](https://github.com/LMhdez/gaslux/pull/353#issuecomment-8033360695), há um candidato local revisto e não publicado, apenas metadata/deny, com 7 testes e Ruff aprovados, sem CI exato ou prova VM; não concede autoridade de instalação ou escrita.

**UEFI #619, 24-12-2026:** a [remediação local inicial](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8033377299) passou 13 testes Pester 5 com mocks, mas revisão independente identificou possível associação à ESP errada por reutilização de letra após desmontagem. Segundo o [seguimento local não publicado](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8033488865), o candidato revisto resolve o disco/partição capturados e verifica GUID/tipo da ESP em vez da letra; 21 testes Pester com mocks passaram. A [revisão independente posterior](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8033521912) considerou tratada a lacuna da letra, mas identificou dois testes Python de guardas a falhar após a mudança de verificações. No [seguimento local](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8033551608), esses guardas foram corrigidos, 7 testes Python direcionados e 23 Pester com mocks passaram, incluindo casos de tipo GPT errado e partição duplicada. Nesse momento o candidato ainda não estava publicado, nem tinha nova revisão independente, CI mais amplo ou aceitação Windows; não houve teste de firmware ou dispositivos reais. A aplicabilidade do finding ao HEAD atual da PR não foi estabelecida.

**Bazzite #357, 24-12-2026:** a [extração local](https://github.com/LMhdez/gaslux/pull/357#issuecomment-8033530677), não publicada e apenas deny-only, foi revista independentemente; o candidato de 8 ficheiros passou 59 testes Windows com 5 skips no-follow/reader. Os casos Linux, o workflow upstream fixado e o CI do candidato não foram executados. O readback Fedora histórico comparou apenas 2 ficheiros empacotados; a verificação de 6 ficheiros foi feita num checkout upstream separado. Assinaturas do publisher e binding source-to-ELF continuam não verificados; não há autoridade de escrita, instalação ou release.

**Seguimentos observados em 24-12-2026:** [#627](https://github.com/LMhdez/gaslux/pull/627) propôs uma extração metadata-only de #353; [#626](https://github.com/LMhdez/gaslux/pull/626) propôs uma extração deny-only de #357, com testes Linux e nove checks reportados como aprovados no HEAD `49403dd929066180d5f4e3ae673cac9a23bfa2e4`. Nessa observação ambas estavam draft; não substituem as stacks originais nem estabelecem source-to-ELF. As notas locais anteriores descrevem o estado à data dos respetivos comentários, não o estado atual destas extrações.

Para #619, um [follow-up separado](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8034272153) foi publicado na branch de candidato em `37080879470b3220f06e370c786fc4a9f5951890`, sem integração ou CI exato. Outra [revisão](https://github.com/LMhdez/gaslux/pull/619#issuecomment-8034669993) identificou bloqueios adicionais de shutdown e marcadores numa combinação local distinta. A aceitação de instalação, rollback e Windows genuíno continua aberta.

### Estado observado às 14:30 UTC — 24-12-2026

- A issue de reconciliação [#617](https://github.com/LMhdez/gaslux/issues/617) foi encerrada após a [verificação](https://github.com/LMhdez/gaslux/issues/617#issuecomment-8035247822) de que o trabalho histórico de #612 foi integrado no merge `ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`. A aceitação Nobara [#611](https://github.com/LMhdez/gaslux/issues/611) continua aberta.
- [#629](https://github.com/LMhdez/gaslux/pull/629), sucessora draft de #623, estava aberta em `3db0855b5a8180b3ab84dc3e1dd891ecfeda9c11`; seis checks associados passaram. Foi reportada revisão técnica local sem bloqueios, não uma aprovação formal no GitHub; a revisão Safety da fronteira privilegiada do publisher continua pendente.
- [#630](https://github.com/LMhdez/gaslux/pull/630), candidata draft que combina #626 e #622, estava aberta em `cbb8c9d1cbe4bc9888f6ffa0f491fc19006eb488`, com dez checks associados aprovados. A [revisão de proveniência](https://github.com/LMhdez/gaslux/pull/630#issuecomment-8035931339) exige correção de linguagem num follow-up local ainda sem CI Linux; checks verdes não resolvem essa limitação.
- [#628](https://github.com/LMhdez/gaslux/pull/628) permanecia draft e aberta. Foram reportadas tentativas normais de integração de #629 e #628, sujeitas aos gates e à revalidação dos HEADs; **não se regista qualquer merge planeado como concluído**. As PRs de origem devem ser preservadas até integração e reconciliação completas.

**Atualização verificada às 14:32 UTC:** [#629](https://github.com/LMhdez/gaslux/pull/629) foi efetivamente merged em `196ac018a721fb1b8d2cec591c30e6ac7bf096c5` às 14:31:49 UTC; os pais são o `dev` anterior `40436377e11b5f5f6cc436e774319204e26bf88f` e o HEAD da PR acima. No momento da observação, os [checks pós-merge](https://github.com/LMhdez/gaslux/commit/196ac018a721fb1b8d2cec591c30e6ac7bf096c5/checks) ainda estavam em curso; não presumir sucesso final. #628 ainda não estava merged.

**Atualização verificada às 14:33 UTC:** GitHub também reporta [#623](https://github.com/LMhdez/gaslux/pull/623) merged pelo mesmo commit, às 14:31:51 UTC; o seu HEAD `07ce2b76dee0546842ecf27f001f70206b000a65` é ancestral do merge, não um segundo merge independente. Dos dez checks pós-merge observados, nove tinham sucesso e `windows-contracts` ainda estava em execução. [#628](https://github.com/LMhdez/gaslux/pull/628) e [#627](https://github.com/LMhdez/gaslux/pull/627) continuavam abertas e draft. A integração Pop!_OS permanece em espera pelos checks exigidos e pela integração serializada de Q4OS; não antecipar esses resultados.

**Atualização verificada às 14:37 UTC:** os dez [checks emitidos no push de `196ac018`](https://github.com/LMhdez/gaslux/commit/196ac018a721fb1b8d2cec591c30e6ac7bf096c5/checks) terminaram com sucesso, sem regressão reportada nos checks emitidos. [`windows-wpf-build`](https://github.com/LMhdez/gaslux/actions/runs/51600631288/job/159488229474) passou associado ao HEAD da #629, mas não foi emitido nesse push; não confundir os dois contextos. O `dev` observado era `196ac018a721fb1b8d2cec591c30e6ac7bf096c5`: GitHub indicava #625 conflituosa e #627/#628/#630 atrás da base, não integradas. O follow-up documental continua local e terá de ser reavaliado contra o `dev` efetivo antes de integração.

**Atualização verificada às 15:11 UTC:** a [#632](https://github.com/LMhdez/gaslux/pull/632), HEAD `d4622a747e8eb3892db633f48c1adf166bd5eba7`, foi merged às 15:10:20 UTC em `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, com pais `196ac018a721fb1b8d2cec591c30e6ac7bf096c5` e o HEAD da PR. GitHub também reporta [#631](https://github.com/LMhdez/gaslux/pull/631), [#622](https://github.com/LMhdez/gaslux/pull/622), [#624](https://github.com/LMhdez/gaslux/pull/624), [#625](https://github.com/LMhdez/gaslux/pull/625), [#626](https://github.com/LMhdez/gaslux/pull/626), [#627](https://github.com/LMhdez/gaslux/pull/627), [#628](https://github.com/LMhdez/gaslux/pull/628) e [#630](https://github.com/LMhdez/gaslux/pull/630) merged pelo mesmo commit; os respetivos HEADs são ancestrais, não merges independentes. Os 21 checks associados ao HEAD da #632 passaram; os [checks do push](https://github.com/LMhdez/gaslux/commit/81b4e86c93fe59ebf4b8e47d70310f96478c92f9/checks) ainda estavam em curso na observação. O merge não substitui as stacks completas #351/#345/#338/#318, #353 ou #357, que permaneciam abertas, nem prova instalação, rollback ou release.

Na [#631](https://github.com/LMhdez/gaslux/pull/631), o [gate amplo](https://github.com/LMhdez/gaslux/actions/runs/51609177174/job/159518023354) reportou 11 falhas, 1266 testes e 217 subtestes aprovados; algumas falhas referem o `ci.yml` upstream ausente e outras exigem diagnóstico individual. A #632 restaurou `test_installation_guards.py` ao baseline e moveu os novos casos para outra suite: o seletor escolheu a suite relocalizada, não o ficheiro amplo inalterado. Assim, os checks verdes da #632 **não comprovam a resolução das 11 falhas** nem que o ficheiro inteiro passou. O candidato documental local ainda parte de `40436377`; três dos seus ficheiros foram também alterados no `dev` posterior e exigem reconciliação, não substituição automática.

**Regressão pós-merge verificada às 15:13 UTC:** no push de `81b4e86c93fe59ebf4b8e47d70310f96478c92f9`, o [Observer QEMU obrigatório](https://github.com/LMhdez/gaslux/actions/runs/51611801408/job/159525776544) falhou em `test_different_real_qemu_process_cannot_claim_peer` com `REMOTE_FD_DISAPPEARED`. O [gaslux-dev-offline](https://github.com/LMhdez/gaslux/actions/runs/51611801408/job/159526468970) falhou em recusa fail-closed perante esse resultado. Os 14 checks emitidos terminaram: **12 passaram**, incluindo `windows-contracts`, **e estes dois falharam**. [`windows-wpf-build`](https://github.com/LMhdez/gaslux/actions/runs/51610950762/job/159522775463) passou na PR, mas não foi emitido no push. Os 21 checks verdes anteriores eram da PR, não provam CI pós-merge verde. Suspender integrações adicionais enquanto a regressão e os gates necessários não forem resolvidos.

**Inventário às 15:15 UTC:** o GitHub mostrava [75 PRs abertas](https://github.com/LMhdez/gaslux/pulls); foi reportada redução líquida de sete face ao inventário anterior. O total é uma fotografia, não um indicador de segurança. A validação histórica Linux read-only pode prosseguir isoladamente, sem alterar fontes, workflows, `dev` ou `main`; isso não levanta a suspensão de integrações.

## Manter permanentemente atualizado

**O instantâneo de 22-11-2026 é histórico e não é o estado vivo do Gaslux.** Antes de cada missão, consultar novamente `dev`/`main`, PRs abertas/fechadas/merged, branches, issues, commits, workflows e execuções no HEAD exato. Sempre que surgir evidência nova, mudança de código/capacidade, finding, merge ou fecho, corrigir as referências afetadas **na mesma intervenção**, preservando a cronologia original e acrescentando a data UTC e os SHAs/URLs das provas.

Responsáveis: Orquestrador/Prompt Engineer corrige instruções e dependências antigas; Backend mantém o seu dossier e provas de instalação/boot; Safety regista findings e regressões; Observer mantém os limites de proveniência HOST/guest; Integrador atualiza relações entre PRs, integração real em `dev`, fechos e o [índice de testes VM](CI_VM_EVIDENCE_INDEX.md). Não manter PRs já merged como pendentes nem reabrir tarefas históricas demonstradas.

**Critério de conclusão:** se uma decisão alterou o estado documentado, atualizar e verificar o documento antes de declarar sucesso; quando não se alterou nenhuma conclusão, uma revalidação não exige reescrita artificial. Se faltar capacidade ou acesso, indicar o ficheiro desatualizado e o bloqueio concreto. Não inventar uma atualização automática agendada: este dever é executado pelos agentes em cada evento relevante. Ver [AGENTS.md](../AGENTS.md) e [AI_POLICY.md](../AI_POLICY.md).

## NOBARA-612-DEV-INTEGRATION-01 — integração verificada em 24-12-2026 UTC

- A [PR #612](https://github.com/LMhdez/gaslux/pull/612) foi integrada em `dev` pelo método `merge`, sem bypass, a partir do HEAD `1123ede00dde91ed0bf248c313506834ad0c1a7d` e do `dev` anterior `6420463b88dca15ce8442049f749ffcfc0e461e5`. O merge commit é [`ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23`](https://github.com/LMhdez/gaslux/commit/ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23), com esses dois pais.
- O diff revisto alterou nove ficheiros para acompanhar a aceitação Nobara e manter a classificação experimental: não introduziu um caminho de instalação em produção nem expôs Nobara no catálogo estável. A thread sobre a frase de segurança do dossier foi respondida e resolvida; os dez checks da PR passaram. Localmente passaram `python -m unittest auto_tests.tests.test_distro_docs_integration` (5 testes) e `python -m unittest auto_tests.tests.test_goal_supervisor` (10 testes).
- **CI pós-merge em `ee7f4c3`: 10/10 SUCCESS**: [recovery evidence](https://github.com/LMhdez/gaslux/actions/runs/51567161421), [multidistro contracts / WPF build](https://github.com/LMhdez/gaslux/actions/runs/51567161488), [goal supervisor](https://github.com/LMhdez/gaslux/actions/runs/51567161494), [GPT identity](https://github.com/LMhdez/gaslux/actions/runs/51567161300), [GPT FD compatibility](https://github.com/LMhdez/gaslux/actions/runs/51567161277), [dev contracts](https://github.com/LMhdez/gaslux/actions/runs/51567161315), [Windows recovery contract](https://github.com/LMhdez/gaslux/actions/runs/51567161271) e [candidate media probes](https://github.com/LMhdez/gaslux/actions/runs/51567161257). [Todos os checks do commit](https://github.com/LMhdez/gaslux/commit/ee7f4c3b51d69f5de5a1f35b6a9a589799f22f23/checks).
- **Limites preservados:** a integração não acrescenta nova execução de VM nem prova de arranque Windows genuíno, atualização efetiva de versão, desinstalação completa ou rollback Windows. Nobara permanece experimental; a aceitação de produção de #611 continua incompleta.

## CORE-361-DEV-INTEGRATION-01 — integração verificada em 22-11-2026 UTC

- A [PR #363](https://github.com/LMhdez/gaslux/pull/363) foi **squash-merged** em `dev` como `09fba3df79302577338d81bd4fbdde9e20913a24`, seguida da correção documental `119b35a4fbc6e74e72171ac4794e37123cfe1b7f`. Pesquisa local-coder read-only não equivale a agente publicador autónomo.
- A [PR #361](https://github.com/LMhdez/gaslux/pull/361) foi **merged** (método `merge`, sem squash/rebase/force-push) em `dev` como [`6129f9cc4b92617d35a4bb5ba47b69c201bbd43a`](https://github.com/LMhdez/gaslux/commit/6129f9cc4b92617d35a4bb5ba47b69c201bbd43a), com pais exatos `119b35a4fbc6e74e72171ac4794e37123cfe1b7f` e HEAD Safety `302f4f02e2968428bfd4c2e4bbf1d8e15582c0a7`. O merge foi executado pela PR com precondição de HEAD e sem override explícito; `main` não foi alterado nesta missão.
- **Composição por blobs Git:** **12/12** caminhos aprovados da #361 idênticos ao seu HEAD e **9/9** caminhos da #363 preservados byte a byte relativamente ao `dev` imediatamente anterior. Zero interseções entre conjuntos alterados; documentação posterior da #363 preservada.
- **Safety:** [parecer #7082951550](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082951550) = `SAFETY_APPROVED_NON_WRITER`, F-361-01/F-361-02 **CLOSED**. [Supervisor #7082985320](https://github.com/LMhdez/gaslux/pull/361#issuecomment-7082985320) delegou integração `dev`. Cinco checks do [HEAD aprovado](https://github.com/LMhdez/gaslux/actions/runs/45049176083) passaram. Branch-protection REST: HTTP 403 `Resource not accessible by integration`, rulesets listados `[]`; tais respostas não comprovam ausência de proteções, mas o endpoint de merge GitHub padrão aceitou a operação. Não foram fabricados reviews ou sign-offs DCO.
- **CI pós-merge aplicável em `6129f9cc`: 6/6 SUCCESS:** [GPT identity](https://github.com/LMhdez/gaslux/actions/runs/45051151896), [media](https://github.com/LMhdez/gaslux/actions/runs/45051151914), [multidistro](https://github.com/LMhdez/gaslux/actions/runs/45051152082), [GPT FD Safety](https://github.com/LMhdez/gaslux/actions/runs/45051151973), [CachyOS contract](https://github.com/LMhdez/gaslux/actions/runs/45051151959) e [Windows recovery](https://github.com/LMhdez/gaslux/actions/runs/45051151886). O workflow Core específico não dispara em `push dev`; o build WPF, o auditor e os testes de proveniência passaram no HEAD exato Safety e a equivalência dos 12 blobs foi confirmada, **não** foi reexecutada essa suite na árvore de merge completa.
- **Limites:** apenas `CONTRACT/STATIC` e evidência read-only, sem boot Mint, Windows 10 guest, dual boot ou uninstall/rollback demonstrados. Laboratório Windows 10 UEFI/GPT com snapshot `clean2`, disco virtual exclusivo, quota e restauro continua não admitido (`E2E_BLOCKED_ENVIRONMENT`). `no_physical_disk_writes=true`; nenhuma promoção `main`/stable. Mudanças posteriores independentes em `dev` não alteram os dois pais nem a árvore do merge registado.

## 1. Como interpretar a história

As PRs documentam hipóteses, código, testes e revisões em pontos diferentes de uma cadeia. **PR fechada não significa integrada**, PR merged para uma branch experimental não significa integrada em dev, CI verde não significa guest boot e boot Linux não significa dual boot Windows recuperável. Verificar sempre os campos state, merged, base.ref, head.sha, merge_commit_sha, checks e artefactos do HEAD exato.

Classificar cada afirmação separadamente:

- **FONTE:** questão, PR, commit, ficheiro, ISO ou documentação oficialmente identificados.
- **IMPLEMENTADO:** código presente num SHA; ainda não implica execução.
- **VALIDADO_OFFLINE:** testes, fixtures, schemas, lint e simulação.
- **VM_REAL:** processo QEMU/OVMF/KVM efetivamente iniciado, guest observado, evidência ligada ao disco e à execução.
- **INSTALADO:** root da distribuição realmente instalado e arrancado sem depender do ambiente live; indicar disco e firmware.
- **DUAL_BOOT:** Linux e Windows reais arrancaram no layout exigido; hash de ficheiros não demonstra autor de uma escrita.
- **RECUPERADO:** rollback/remoção com Windows, boot, partições, BCD/WinRE, ESP/MBR, encriptação e ownership comprovados.
- **ESTÁVEL:** apenas para a configuração que satisfaz toda a matriz de release. Nunca inferir de uma célula de CI.

São níveis de evidência, não um contador de percentagem.

## 2. Linha histórica documentada (16–22/11/2026)

| Período | Evidência e conclusão limitada | Consequência para novos prompts |
| --- | --- | --- |
| 16/11 — descoberta | [#1](https://github.com/LMhdez/gaslux/pull/1) e [#2](https://github.com/LMhdez/gaslux/pull/2): descoberta Archiso, stage-target protegido e verificação read-only; não constituíam backend bootável nem integração Windows. | Não voltar a tratar identificação de ISO como instalação. |
| 16/11 — handoff | [#10](https://github.com/LMhdez/gaslux/pull/10): handoff Ed25519 com binding de nonce, identidade de disco, ISO, parâmetros e Windows ESP; QEMU/sintéticos, mas sem emissor Windows/EFI confiável de produção. | Reutilizar o contrato assinado sem declarar trust root completa. |
| 16/11 — primeiro Linux instalado | [#36](https://github.com/LMhdez/gaslux/pull/36), [Actions 43954231860](https://github.com/LMhdez/gaslux/actions/runs/43954231860): descrição de pacstrap real e primeiro boot CachyOS headless em QCOW2 próprio, com segundo QEMU sem ISO. | Prova apenas da VM isolada, não da coexistência Windows nem de desktop completo. |
| 16–17/11 — updates/falhas | [#42](https://github.com/LMhdez/gaslux/pull/42) acrescentou ensaios de pacote/GRUB, overlays QCOW2 e corte SIGKILL; [issue #3](https://github.com/LMhdez/gaslux/issues/3) e [#71](https://github.com/LMhdez/gaslux/issues/71) exigem dual boot Windows, updates e recuperação. | Testes de atualização isolada não resolvem os gates Windows. |
| 16–17/11 — arquitetura multidistro | [#7](https://github.com/LMhdez/gaslux/pull/7) integrou AGENTS e plano multidistro; main conserva a família Mint/Zorin e os adaptadores BIOS/MBR, UEFI/GPT existentes. | Não reconstruir firmware/rollback do zero; cada família mantém backend próprio. |
| 17–20/11 — integração incremental | [#175](https://github.com/LMhdez/gaslux/pull/175) integrou contratos prewrite Mint/Zorin, validação ISO e gate Bazzite read-only, incluindo o workflow de login live Mint; não promoveu Bazzite. | Inspecionar dev antes de replicar funcionalidade de PR antiga. |
| 18–21/11 — Windows e COW | [#192](https://github.com/LMhdez/gaslux/pull/192), [#205](https://github.com/LMhdez/gaslux/pull/205) e [#263](https://github.com/LMhdez/gaslux/pull/263): experiências Windows 10, Archiso e target partilhado, com consents e fronteiras de writable overlays. | Uma gravação em COW descartável não prova rollback in-place do Windows. |
| 19–22/11 — Mint forense | [#204](https://github.com/LMhdez/gaslux/pull/204), [#233](https://github.com/LMhdez/gaslux/pull/233), [#260](https://github.com/LMhdez/gaslux/pull/260), [#271](https://github.com/LMhdez/gaslux/pull/271), [#274](https://github.com/LMhdez/gaslux/pull/274), [#276](https://github.com/LMhdez/gaslux/pull/276), [#278](https://github.com/LMhdez/gaslux/pull/278): testemunho de shutdown, checkpoints A/B, integridade de braços e inventários ESP/Recovery. | Não atribuir alterações ESP/Recovery a Mint ou Windows apenas por divergência SHA; pedir A/B independente e evidência por ficheiro. |
| 19–22/11 — outras distros | Zorin [#264](https://github.com/LMhdez/gaslux/pull/264), Pop [#232](https://github.com/LMhdez/gaslux/pull/232)/[#298](https://github.com/LMhdez/gaslux/pull/298)/[#324](https://github.com/LMhdez/gaslux/pull/324), Q4OS [#256](https://github.com/LMhdez/gaslux/pull/256)/[#299](https://github.com/LMhdez/gaslux/pull/299)/[#318](https://github.com/LMhdez/gaslux/pull/318), Bazzite [#250](https://github.com/LMhdez/gaslux/pull/250)/[#262](https://github.com/LMhdez/gaslux/pull/262)/[#320](https://github.com/LMhdez/gaslux/pull/320). | Não assumir que todas as experiências chegam à mesma fase, nem transplantar bootloader, rootfs ou instalador entre famílias. |
| 20–22/11 — Observer | Cadeias [#259](https://github.com/LMhdez/gaslux/pull/259), [#270](https://github.com/LMhdez/gaslux/pull/270), [#292](https://github.com/LMhdez/gaslux/pull/292), [#294](https://github.com/LMhdez/gaslux/pull/294), [#312](https://github.com/LMhdez/gaslux/pull/312), [#319](https://github.com/LMhdez/gaslux/pull/319), [#321](https://github.com/LMhdez/gaslux/pull/321): evidência local FD/QMP/transport e separação de imports. | Atestação do peer Unix/processo local ≠ autenticação do guest, do backing ou autoridade para agir. |
| 22/11 — integração segura | Em dev foram integradas extrações delimitadas: [#302](https://github.com/LMhdez/gaslux/pull/302) SQLite offline, [#307](https://github.com/LMhdez/gaslux/pull/307) leitor GPT FD, [#308](https://github.com/LMhdez/gaslux/pull/308) NTFS mount fail-closed, [#309](https://github.com/LMhdez/gaslux/pull/309) schemas Q4OS, [#316](https://github.com/LMhdez/gaslux/pull/316) screenshot offline, [#322](https://github.com/LMhdez/gaslux/pull/322) GPT S-01 e [#319](https://github.com/LMhdez/gaslux/pull/319) HOST/FD deny-only. | Preservar blobs, testes e histórico; fechar apenas trabalho comprovadamente substituído; o merge do diagnóstico não habilita o instalador. |
| 22/11 — delegação | [#303](https://github.com/LMhdez/gaslux/pull/303) e commits posteriores de AGENTS/AI_POLICY explicitaram integração delegada e testes VM isolados no Actions. | Sem pedido humano por cada merge/teste elegível; respeitar gates reais, release e hardware físico separados. |

Esta cronologia descreve **o que as fontes afirmam ter demonstrado**; não substitui a inspeção do log/artefactos antes de usar um resultado como prova atual. Em especial, [issue #3](https://github.com/LMhdez/gaslux/issues/3) é um gate **CachyOS**, não uma issue de aceitação universal para Mint/Zorin. [Issue #254](https://github.com/LMhdez/gaslux/issues/254) é o gate Bazzite.

## 3. Ordem de consulta para todos os agentes

1. **Estado vivo:** comparar dev/main, PRs abertas e fechadas, HEAD/base, dependências, commits relevantes, checks Actions e issues; não copiar HEADs de um relatório antigo.
2. **Contrato de produto:** ler ARCHITECTURE, AGENTS, AI_POLICY, CONTRIBUTING, MULTIDISTRO_PLAN, RELEASES e schemas antes de alterar produção; para uma distro, ler o dossier em [distro-backends](distro-backends/README.md).
3. **História específica:** procurar a PR mais antiga com a capacidade requerida, as correções posteriores e eventuais commits já integrados em dev. Comparar blobs e caminhos, não apenas nomes de PR.
4. **Âmbito de evidência:** confirmar se a Action correu em push/PR/merge sintético, checkout SHA real, passos e artefactos. Workflow não é execução; verde não é prova de guest/boot se o passo foi SKIPPED ou mock.
5. **Próximo incremento mínimo:** selecionar uma causa verificável, teste RED, correção delimitada, teste GREEN, ação CI existente, revisão Safety proporcional e integração/limpeza se elegível.
6. **Relatório:** separar executado, simulado, observado, bloqueado e não testado. Cada claim material deve indicar SHA, workflow/run e limite.

## 4. Contrato para o orquestrador / prompt engineer

Um bom prompt Gaslux especifica: agente e identidade LMHDEZ; missão única; fonte/PR/HEAD **como referência a reconfirmar**; branch existente a reutilizar; alterações permitidas; teste que comprova a hipótese; CI/VM adequada; autoridade de escrita confinada; critérios de STOP; destino de integração; resultado verificável com links e SHAs.

**Evitar os anti-padrões históricos:**

- Enviar o Integrador sempre para as três PRs recentes enquanto as cadeias antigas ficam abertas.
- Pedir inventário geral repetidamente, ou propor nova PR/branch de integração para cada correção.
- Pedir confirmação humana cerimonial quando a delegação em dev e os gates aplicáveis já autorizam o merge.
- Tratar indisponibilidade de um workflow, imagem Windows, artifact ou KVM como autorização para simular um PASS.
- Mandar executar um QEMU já executado sem uma lacuna de evidência concreta; ou proibir indiscriminadamente VMs isoladas que já são permitidas.
- Declarar uma causa de escrita ESP/Recovery a partir de duas somas SHA sem observar o escritor.
- Solicitar nova auditoria integral quando só dois ficheiros mudaram e existe parecer anterior válido para o resto.

**Estrutura de prompt recomendada:** MISSÃO → ESTADO A REVALIDAR → HERANÇA/PRs A REUTILIZAR → DIFERENCIAL → RED/GREEN → ACTIONS/VM → SAFETY → MERGE/FECHO/RECUPERAÇÃO → RELATÓRIO. Não inserir metas arbitrárias de commits ou PRs.

## 5. Contrato para o Integrador

- **Fila mais antiga primeiro**, salvo defeito crítico novo: investigar #42, #56, #168, #180, #192, #204, #205, #217 e as suas cadeias, sem assumir que continuam abertas. Registar trabalho exclusivo, sobreposições, branch base e sucessores.
- **Unificar antes de duplicar:** escolher uma branch/PR existente da família; preservar testes, assinaturas e provas de origem. Usar extração mínima direta para dev quando o stack inteiro é experimental. Não copiar códigos de writer/guest operacional inadvertidamente.
- **Autorização delegada:** merges de PRs tecnicamente aptas para dev não exigem nova aprovação humana por PR **a menos que** branch protection, regras reais, política ou risco reservado o imponham. A revisão técnica independente de Safety deve ser proporcional ao risco; jamais forjar GitHub APPROVE, DCO ou checks.
- **Merge real:** fixar HEAD, comparar com dev, confirmar required checks e findings, executar merge com expected SHA, conferir novo commit e CI pós-merge. Se CI crítica falhar, parar os merges seguintes.
- **Depois do merge:** fechar PRs cuja substituição esteja comprovada e manter referências/SHAs; tentar apagar apenas branches ancestrais e sem dependentes com ferramenta autenticada e autorização. A inexistência de operação delete-ref no conector é um bloqueio de capacidade, não motivo para novo inventário semanal.
- **Métricas:** PRs abertas/fechadas/merged, branches totais/eliminadas, dev HEAD antes/depois, CI pós-merge. Não contar um comentário ou uma análise como redução.

## 6. Contrato para Safety

- Auditar o **diferencial e a fronteira de autoridade**. Para cada finding: adversário, pré-condição, código/linha, prova RED, correção necessária, prova GREEN, efeito sobre Windows e parecer restrito ao HEAD.
- Verificar GPT primária/secundária, CRC, LBAs reservados, setor 512/4096, identidade FD e TOCTOU; NTFS/BitLocker, ESP/EFI/BCD/WinRE, MBR/EBR, boot/NVRAM, ownership e checkpoints.
- Revisitar exemplos históricos: [#286](https://github.com/LMhdez/gaslux/pull/286)/[#307](https://github.com/LMhdez/gaslux/pull/307) (path vs FD), [#315](https://github.com/LMhdez/gaslux/pull/315)/[#322](https://github.com/LMhdez/gaslux/pull/322) (snapshot GPT), [#319](https://github.com/LMhdez/gaslux/pull/319) (O_PATH e identidade local), [#298](https://github.com/LMhdez/gaslux/pull/298)/[#324](https://github.com/LMhdez/gaslux/pull/324) (subprocessos/pathnames de mesma UID).
- Dados A/B: preservar baseline físico do QCOW2, backing, OVMF VARS e TPM por braço; inventariar ESP/Recovery por ficheiro. SHA divergente não atribui causalidade ao guest/host.
- Uma VM Actions descartável pode escrever **nos seus discos virtuais possuídos** com opt-in do workflow e verificação de isolamento; isso não equivale a autorização de writer Gaslux em Windows real.
- Pareceres possíveis: ACCEPTABLE_DENY_ONLY, CHANGES_REQUIRED, BLOCKED_EVIDENCE, ACCEPTABLE_FOR_SCOPED_INTEGRATION; descrever exatamente o âmbito, nunca estabilidade genérica.

## 7. Contrato para o Observer

- Separar plano de controlo, transporte, testemunho e origem: claim QMP, socket Unix/peer local, PID/início/FD do processo, descritor de imagem, backing/overlay, bytes GPT, guest boot, observação de UI e autoridade de comando.
- **CLAIMED ≠ LOCALLY_MEASURED ≠ guest attested**. SO_PEERCRED, /proc/PID/fd, O_PATH, leitura QMP, digest de imagem e ID de sessão não autenticam automaticamente o guest nem a associação entre QMP block device e disco real.
- Preservar separação entre import offline em dev e controlador experimental em branches. A integração de [#319](https://github.com/LMhdez/gaslux/pull/319) não transforma Observer em instalador.
- Para sinais host, fixar identity e ciclo de vida do processo/FD; recusar O_PATH, O_RDWR, symlinks/hardlinks, troca/ABA e fdinfo incompleto. Para guest, exigir canal/trust root independente antes de avançar de observação para capacidade.
- UI Q4OS: parar antes de Install; screenshots/OCR e ZIP histórico não provam clique seguro, instalação ou dual boot. Artefactos sintéticos e reais são classes diferentes.
- Nenhuma leitura/proveniência concederá automaticamente capacidades de guest input, writes, instalação, BootNext ou release.

### CachyOS — aditamento de proveniência ESP/RAW em 22-11-2026

A [PR #314](https://github.com/LMhdez/gaslux/pull/314), empilhada em #279, atingiu o HEAD `a341bd059916a151fa49fb58435a69945e005d5a` com [Action #45020744228](https://github.com/LMhdez/gaslux/actions/runs/45020744228) **SUCCESS (85 testes offline)**. O diferencial de sete commits adicionou contrato de captura por FD RAW sintético, ESP GPT/FAT32 e consistência de claims QEMU, não medição autenticada de QEMU histórico. O parecer ETW-01 `APPROVED_OFFLINE_DENY_ONLY` mantém-se limitado ao HEAD anterior. Um controlo explícito contra Linux `O_PATH` e regressão foram adicionados depois, até `f5efccd50507248ca447fa5883900d951289c551`; [Action #45021184614](https://github.com/LMhdez/gaslux/actions/runs/45021184614) **SUCCESS no HEAD final**: 86/86 regressões offline, Ruff e compileall. A [reauditoria diferencial Safety](https://github.com/LMhdez/gaslux/pull/314#issuecomment-7078980928) permanece pendente antes de integração; nada disto prova origem QCOW2 histórica ou guest.

O Orquestrador não deve pedir outro parser FAT32/ETW, repetir ETW-01 ou promover resultados de RAW sintético a proveniência Windows. Próxima prova útil: checkpoint QCOW2 privado/assinado, identidade/geração QEMU, FD e backing, QMP `query-block` e vínculo independente `blk`→disco Windows, ainda deny-only; depois controles A1/A2 antes de B1/B2. Não confundir QEMU host-only com boot Windows.

## 8. Contrato para cada backend

| Backend | Código/cadeia histórica a investigar | Próxima prova útil, sem repetir o já feito |
| --- | --- | --- |
| Mint | #175, #204/#233/#260, #271/#274/#276/#278 | Explicar/contrastar A/B Windows e Mint; integridade ESP/Recovery/BCD/WinRE e rollback, preservando regressões BIOS/UEFI. |
| Zorin | #175, #224/#264/#277/#281 | Instalação nativa em layout Windows real de VM, TOCTOU GPT, ambos os boots, updates e recuperação. |
| CachyOS | #1/#2/#10/#36/#42, #56/#180/#205/#248/#263/#279/#314 | Pacstrap/Archiso/firstboot reaproveitados; falta provar Windows partilhado, GRUB/EFI updates, transação e rollback de #3/#71. |
| Pop!_OS | #232, #291/#293/#296/#298, #323/#324 | Trust do binário distinst, seis GPT, ESP partilhada/separada, systemd-boot e paths de subprocessos antes do teste instalado; BIOS/GRUB apenas se provado. |
| Q4OS | #231, #256/#266/#299/#318, #258/#270/#317 | ISO/Calamares nativo, QMP observável e provenance; nunca confundir instalação em pasta Windows com root nativa; UI não é execução. |
| Bazzite | #175, #250/#262/#280/#320, [issue #254](https://github.com/LMhdez/gaslux/issues/254) | UEFI/GPT apenas; autenticar ISO + OCI/bootc, determinar write-set/ESP; trust root e rollback não demonstrados. BIOS/MBR bloqueado. |

Os números acima são pistas históricas. Uma PR pode já estar fechada, substituída ou integrada; **consultar o estado atual antes de decidir**. A família Debian/Ubuntu de Mint/Zorin é baseline de regressão, não um backend genérico copiável para Archiso, System76 ou Fedora Atomic.

## 9. Regras para ensaios VM no GitHub Actions

A autorização está em [AI_POLICY](../AI_POLICY.md) e [AGENTS](../AGENTS.md): permitir testes com QEMU-system/KVM (se disponível), SeaBIOS/OVMF, ISO real verificada, guest instalado, escrita no **ficheiro de disco virtual privado**, reboot, update, corte de energia e rollback, sem aprovação humana por cada execução. O próprio workflow deve conter opt-in de execução guest destrutiva; falhar sem isolamento, media/proveniência ou snapshot adequado. Nunca anexar dispositivos de bloco host, discos físicos ou partilhas exteriores como alvo RW. Segredos e token Actions são fronteiras independentes.

Não inventar novos workflows se o existente já cobre o caso. Consultar [índice de VM e CI](CI_VM_EVIDENCE_INDEX.md), inclusive workflows nas **branches de PR**, e revalidar exatidão dos comandos e do job. Distinguir LIVE, VM INSTALLED, WINDOWS GUEST, DUAL BOOT, UPDATE, RECOVERY e OFFLINE. Job SKIPPED ou contrato estático não comprova arranque real.

## 10. Relatório mínimo e critérios de fecho

Publicar como GASLUX AGENT REPORT: agent_id/role, conta LMHDEZ, data UTC, branch/base, HEAD antes/depois, origem dos blobs, ficheiros, testes e comandos com nível de evidência, Actions/artefactos, findings, gates de autoridade, PRs merges/fechos, branches eliminadas e próximos bloqueios. Não utilizar outra conta nem afirmar ações não realizadas.

**Critério de execução:** entregar código validado e/ou um merge/fecho/limpeza efetivos quando houver operação apta e autorizada; ou declarar o menor bloqueio técnico comprovável e passar à próxima tarefa elegível. Nunca alegar que o produto inteiro é estável por uma extração offline ou um guest boot isolado.


## Atualização de reconciliação Observer — 22/11/2026

A [PR #294](https://github.com/LMhdez/gaslux/pull/294) foi **encerrada sem merge** às 12:32 UTC, depois da comparação técnica detalhada com a #319 (merge `b57bbf97057a154beeb744bcbeef710687d520b4`) e a #312 (merge `e382cad6760ad71df03bebf463f435f682a07508`). A [prova de cobertura](https://github.com/LMhdez/gaslux/pull/294#issuecomment-7079175900) confirma as 16 funções de teste HOST/FD históricas, os sete testes F-01/F-02/F-03, as importações isoladas e regressões O_PATH no dev. O JSON sintético histórico manteve o blob `f2fd492aa7fb40c60510b2fa0c106eb808ac99a0`. A branch original da #294 e a workflow antiga (SHA `e7941ef3eb26c0cae1a2d7fbe1b3009eb050c5c9`) permanecem recuperáveis; não foram eliminadas. A #325 prossegue como experiência QEMU distinta, com deny-only, sem autorizar guest, disco, rollback ou instalação. A #259 e o controller experimental não foram integrados pela reconciliação.


## Referências de segurança

- [Plano de arquitetura/rollback](ARCHITECTURE.md) e [matriz multidistro](MULTIDISTRO_PLAN.md).
- [Critérios CachyOS #3](https://github.com/LMhdez/gaslux/issues/3), [Windows 11 #71](https://github.com/LMhdez/gaslux/issues/71), [Bazzite #254](https://github.com/LMhdez/gaslux/issues/254).
- [Guias técnicos por backend](distro-backends/README.md), [contratos partilhados](distro-backends/SHARED_CONTRACTS.md).

## 2026-11-22 — Safety-2 process-lifecycle boundary in #346

[Safety #355](https://github.com/LMhdez/gaslux/pull/355) demonstrated on
the immutable source #346 `9306d0fff8cc89794b83fe002ae133c110e641ae`
that a dead `qemu-img` leader can leave a live descendant holding stdout:
[expected RED #45037813419](https://github.com/LMhdez/gaslux/actions/runs/45037813419).
The outcome SUCCESS is **not** cleanup success. Integrator-2 published a
scoped process-session correction into the **same #346 branch** at
`4ab0f13b718fabf4d8cb5598626ae3df67eafce1`, real-process
regressions at `431599b0b5e6f04f9b7617c028bfb1091771cef7`,
and test lint adjustment at `00f93376210c3bce8ab01e3ceb237a70cb0a78b8`.
Independent Safety-2 GREEN and approval remain pending. The original
Safety oracle's `Popen` test launcher must forward the production
`start_new_session` kwarg to reproduce the new group ownership
faithfully; do not weaken its survivor assertion. Dependent #356 remains
unmerged, and all results remain read-only HOST-only with no authenticated
128-GiB full backing hash or Windows recovery.


### 2026-11-22 — #346 candidate test result

Producer CI on `6c2af28acd7da24ce127de0909c66e15147ff873`
[push #45054177113](https://github.com/LMhdez/gaslux/actions/runs/45054177113)
and [PR #45054181689](https://github.com/LMhdez/gaslux/actions/runs/45054181689)
completed SUCCESS with real stopped-QEMU and new process-group regressions.
This is not the independent Safety-2 GREEN. Exact-head Safety-2
re-execution was requested in
[PR #355 comment #7083477427](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083477427);
do not close SAFETY2-346-01 before that replay/review.

## 2026-11-22 — #346 reconciled after #337 dev integration

Corrected #346 source at `49389810a46d43bee407304a237b912b2faebc07` was composed after #337 landed in dev at `c97cef409c39f6d488d9ec0722b3cfa845685826`. The paragraphs above are retained as dated snapshots; the later [Safety-2 RED→GREEN decision](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) closed `SAFETY2-346-01` only in the offline HOST read-only boundary. The newly composed HEAD requires fresh CI. No change to `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, guest trust or Windows rollback/writer authority.

## 2026-11-22 — #356 composition after Safety-2 cleanup closure

The [independent Safety-2 verdict](https://github.com/LMhdez/gaslux/pull/355#issuecomment-7083769456) closed **only** `SAFETY2-346-01` in #346 at `49389810a46d43bee407304a237b912b2faebc07`. Draft #356 now composes that corrected subprocess function through a non-destructive two-parent merge with the earlier #356 branch (`83489eee123c124266b0c514b8f20e6e19ca9bc2`). The function retains separate POSIX session, `waitid(WNOWAIT)`, owned group SIGKILL before leader reaping, bounded disappearance and `QEMU_INFO_CLEANUP_FAILED`. The independent oracle is unchanged and replayed using an immutable #355 checkout. The #356-specific QCOW2 header/geometry, estimated free-space checkpoint capacity `checkpointReserveProven=false` and final allocated-block recheck remain. The new composed SHA needs independent *differential* Safety review and exact-head CI; parent approval is not transitively granted. `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, and `checkpointRestorationProven=false` remain mandatory. No guest, actual Windows rollback, full RAW hash or writer authorization.

## 2026-11-22 — Integrator-2 #356 non-destructive merge, actual CI evidence

#356's original `83489eee123c124266b0c514b8f20e6e19ca9bc2` and corrected #346 `49389810a46d43bee407304a237b912b2faebc07` were merged with **both parents** at `22d8da1df232e0216a882242d349562bbecdcd7d`, no force-push, no upstream branch changes. The exact code HEAD `a6e2f01ee061f05917eb1930dadbc1dfb099905d` has [push #45057466420](https://github.com/LMhdez/gaslux/actions/runs/45057466420), [PR #45057470701](https://github.com/LMhdez/gaslux/actions/runs/45057470701), [docs #45057470700](https://github.com/LMhdez/gaslux/actions/runs/45057470700), all SUCCESS. Independent original #355 Safety oracle ran in a separate pinned checkout and passed 15 cases against the composed module; no production writer or Guest boot. **PASS_COMPOSITION_READY_FOR_SAFETY**, awaiting GASLUX-SAFETY-2's separate exact-SHA differential judgement. The original `SAFETY2-346-01` remains CLOSED_OFFLINE_ONLY. No dev/main merge or Windows recovery authority.

## 2026-11-22 — #356 propagated after dev #337/#346 integration

The existing #356 candidate `4886c1e7f1f835c71cf2fe1351ff834e92bea334` was independently approved for HOST read-only by [Safety-2](https://github.com/LMhdez/gaslux/pull/356#issuecomment-7084162704). After #337 and #346 were merged into `dev`, this integration candidate reuses the same verified #356 large-sparse module blob `a1a6364b12cf9a6b988eb124e2aa66e374c32cfe` and independently pinned #355 oracle. Earlier dated lines saying Safety-2 was pending remain historical. The new combined HEAD still needs exact-head CI and ancestry/compatibility checks before a dev merge. `FULL_BACKING_HASH_NOT_COMPLETED`, `DENY_NO_WRITER`, `checkpointReserveProven=false`, `checkpointRestorationProven=false`, and `productionStorageWritesAuthorized=false` remain mandatory; no Windows or Guest recovery proof.


## 2026-11-24 — PR #393: auxiliar Mint não escritor integrado em dev

A [PR #393](https://github.com/LMhdez/gaslux/pull/393) foi integrada em `dev` no merge commit [`e61e42457bbabb2cc9d62269f3a892692e166307`](https://github.com/LMhdez/gaslux/commit/e61e42457bbabb2cc9d62269f3a892692e166307), a partir de `dev@93debc5c27538ec8b4b9b4917b05184c7369e256` e do HEAD revisto `935527ac696a086e8c7d1eaac3fcfec484a3ab2c`.

- O único delta funcional acrescenta `assess_mint_lifecycle(evidence)` a `assets/live/gaslux_distribution_capabilities.py`. O helper enumera oito gates de evidência, exige o booleano literal `True` e mantém `installationAuthorized=False` e `releaseEligible=False`. Não invoca instalador, writer, guest ou operações de armazenamento.
- Revisões técnicas: [Safety `SAFETY_APPROVED_NON_WRITER`](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126656760) e [avaliação do backend Mint](https://github.com/LMhdez/gaslux/pull/393#issuecomment-7126717329). Ambas são comentários técnicos na conta partilhada, não uma aprovação humana GitHub separada.
- CI do HEAD da PR: [multidistro #45358863330](https://github.com/LMhdez/gaslux/actions/runs/45358863330), [CachyOS read-only #45358863160](https://github.com/LMhdez/gaslux/actions/runs/45358863160) e [Windows recovery fixtures #45358863174](https://github.com/LMhdez/gaslux/actions/runs/45358863174), 3/3 SUCCESS.
- CI pós-merge no commit `e61e4245`: [#45360305046](https://github.com/LMhdez/gaslux/actions/runs/45360305046), [#45360305083](https://github.com/LMhdez/gaslux/actions/runs/45360305083), [#45360305164](https://github.com/LMhdez/gaslux/actions/runs/45360305164), [#45360305212](https://github.com/LMhdez/gaslux/actions/runs/45360305212), [#45360304961](https://github.com/LMhdez/gaslux/actions/runs/45360304961), [#45360305091](https://github.com/LMhdez/gaslux/actions/runs/45360305091) e [#45360305701](https://github.com/LMhdez/gaslux/actions/runs/45360305701): 7/7 SUCCESS. Os dois commits documentais seguintes (`e16edd1e` e `5c34b166`) também passaram os sete workflows push cada.

**Limite de prova:** STATIC/CONTRACT apenas. Não demonstra instalação Mint, primeiro arranque instalado, dual boot, Windows pós-instalação, updates, uninstall ou rollback. A dispensa de VM aplica-se apenas a este helper inerte; não reduz os gates do backend Mint nem altera `release-config.json`. Nenhum disco físico, partição, ESP, BCD, WinRE, NVRAM ou Secure Boot foi modificado.

**Estado de integração:** PR #393 fechada com merge em `dev`; `main` permaneceu em `61d64188b3545b465b22e4a2783401d0f0c3e273`. A promoção para `main` continua separada e não é autorizada por esta integração.