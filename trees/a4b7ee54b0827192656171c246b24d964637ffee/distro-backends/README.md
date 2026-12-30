# Backends de distribuição — investigação operacional
Revisão: **2026-11-19**. Base de integração: **dev**; `main` mantém apenas Mint/Zorin no catálogo estável. Etiquetas: DOCUMENTADO (upstream), IMPLEMENTADO (código), COMPROVADO (teste real identificável), PENDENTE, BLOQUEADO. Ver [contratos partilhados](SHARED_CONTRACTS.md). Nenhuma linha desta matriz autoriza escrita real.

<<<<<<< 40436377e11b5f5f6cc436e774319204e26bf88f
> **Nota de atualização de 22-11-2026:** o quadro seguinte conserva o instantâneo histórico de 19-11. Para saber que PRs posteriores foram integradas/fechadas e quais os laboratórios GitHub Actions efetivos, consultar o [histórico e manual operacional dos agentes](../AGENT_HISTORICAL_PLAYBOOK.md) e o [índice CI/VM](../CI_VM_EVIDENCE_INDEX.md), depois revalidar HEADs e resultados no GitHub. A [issue #3](https://github.com/LMhdez/gaslux/issues/3) cobre os critérios CachyOS e a [issue #254](https://github.com/LMhdez/gaslux/issues/254) os gates Bazzite; nenhuma é prova de estabilidade de outras distribuições. As autorizações limitadas para testes em discos virtuais descartáveis do Actions estão em [AGENTS](../../AGENTS.md) e [AI_POLICY](../../AI_POLICY.md), sem acesso a discos reais.

=======
>>>>>>> 9b434a6a2b96b7a02fded73eb2ef66753bddde5d
| Backend | Firmware/tabela no Gaslux | Bootloader/instalador | Estado verificado e bloqueios | Próxima prova |
|---|---|---|---|---|
| [Linux Mint](MINT.md) | BIOS/MBR e UEFI/GPT: caminhos de infraestrutura em main; conformidade fim-a-fim ainda exige provas por cenário | GRUB BIOS ou GRUB EFI com shim assinado onde o firmware/ISO o suportem; instalador Ubuntu/Mint integrado na edição ISO; identificar binário e versão exacta na imagem fixada antes de declarar unattended | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |
| [Zorin OS](ZORIN.md) | BIOS/MBR e UEFI/GPT na infraestrutura existente; exigir prova fim-a-fim independente | GRUB BIOS e GRUB EFI com shim conforme binários assinados presentes; instalador Ubuntu/Zorin realmente presente na ISO 18.1; nome, versão e automatização exactos requerem inspecção da imagem | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |
| [CachyOS](CACHYOS.md) | BIOS/MBR e UEFI/GPT a investigar/testar; nenhuma combinação declarada estável no Gaslux | GRUB Arch próprio/EFI e BIOS conforme implementação efectivamente verificada; não reutilizar dpkg/shim Debian; Archiso real, pacstrap/pacman como estratégia proposta na issue #3; eventual Calamares da ISO oficial exige auditoria separada | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |
| [Pop!_OS](POPOS.md) | UEFI/GPT em ensaios; BIOS/MBR apenas após teste real e confirmação upstream; Secure Boot activo BLOQUEADO sem solução unattended verificada | systemd-boot em UEFI; GRUB em Legacy BIOS quando suportado pela versão exacta; Secure Boot desactivado segundo orientação System76, confirmar por release; System76 distinst e integração nativa Pop; API CLI/config específica requer fonte e artefacto da ISO examinados | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |
| [Bazzite](BAZZITE.md) | APENAS UEFI/GPT no Gaslux; BIOS/MBR BLOQUEADO antes de escrita; Secure Boot que requeira MOK manual BLOQUEADO | cadeia Fedora Atomic e deployment ostree/rpm-ostree; implementação EFI e política Secure Boot exigem comprovação da ISO exacta; instalação Fedora Atomic conforme ISO oficial (Anaconda/fluxo atomic comprovado por release), não copiar squashfs | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |
| [Q4OS](Q4OS.md) | BIOS/MBR e UEFI/GPT a provar para mídia/versão; sem provas de end-to-end | GRUB BIOS/EFI conforme a ISO e instalação nativa; rever actualizações e localização exacta da instalação; Calamares SE estiver realmente na ISO verificada, caso contrário instalador nativo que a edição efectivamente forneça | PENDENTE: sem sequência fim-a-fim e rollback comprovados | Verificar ISO, executar cadeia VM controlada |

<<<<<<< 40436377e11b5f5f6cc436e774319204e26bf88f
## Documentação viva — responsabilidade por backend

O [dossier Nobara](NOBARA.md) regista o candidato UEFI/GPT e as evidências de arranque e proveniência disponíveis após o instantâneo de 19-11.

Em cada mudança relevante (ISO/proveniência, capacidades, código, finding Safety, boot/rollback, CI/VM, merge, fecho de PR ou gate), o agente do backend mantém o dossier correspondente atualizado **na própria tarefa**, com data UTC, HEAD, URL da evidência e limites. Safety/Observer atualizam os contratos de confiança e o Integrador verifica os links e o estado pós-merge. O Prompt Engineer deve consultar sempre [o manual histórico](../AGENT_HISTORICAL_PLAYBOOK.md), [o índice de GitHub Actions/VM](../CI_VM_EVIDENCE_INDEX.md) e o GitHub atual antes de emitir instruções.

A matriz de 19-11-2026 abaixo é um instantâneo preservado: juntar notas de atualização em vez de reescrever provas antigas. Não converter CI offline em instalação real nem criar PRs/branches redundantes para manter documentação.

=======
>>>>>>> 9b434a6a2b96b7a02fded73eb2ef66753bddde5d
## Hierarquia das fontes
1. `release-config.json` **main**: apenas Mint 22.3/Zorin 18.1, com ISO, tamanho e SHA fixados; os valores aqui transcritos não substituem a validação do catálogo assinado.
2. [Arquitectura](https://github.com/LMhdez/gaslux/blob/dev/docs/ARCHITECTURE.md), [Plano multidistro](https://github.com/LMhdez/gaslux/blob/dev/docs/MULTIDISTRO_PLAN.md), [AGENTS](https://github.com/LMhdez/gaslux/blob/dev/AGENTS.md), [política IA](https://github.com/LMhdez/gaslux/blob/dev/AI_POLICY.md), [issue #3](https://github.com/LMhdez/gaslux/issues/3), [PR #7](https://github.com/LMhdez/gaslux/pull/7).
3. Páginas upstream listadas por distribuição (links a verificar contra a versão exacta); workflows de PRs podem estar desactualizados ou ter corridas posteriores. A data de referência deste inventário é 19-11-2026, não é uma verificação de todos os artefactos CI.
4. Não extrapolar um teste `SUCCESS` de um HEAD/fixture para outro. Verificar logs, SHA, anexos e evidência negativa antes de usar a etiqueta COMPROVADO.

## Ordem de execução segura
Consolidar regressões e first boot de Mint/Zorin; depois concluir handoff/instalação nativa de CachyOS; estudar/automatizar distinst de Pop!_OS; validar mídia/Calamares de Q4OS; finalmente instalação Atomic/deployment de Bazzite. A ordem ajusta-se apenas após comparação dos HEADs e evidências actuais.

## Regras da investigação
Esta PR documenta **contratos e hipóteses condicionais**. Não altera implementações, catálogo, schemas, boot ou firmware. Segurança e recuperação prevalecem sobre suportar mais distribuições. Falta de prova implica **PENDENTE/BLOQUEADO**, nunca parâmetro inventado.


## Evidência comparável — estado observável no dia 19-11-2026
| Backend | ISO específica e trust | Teste real mais representativo | Resultado honesto | Bloqueio dominante |
|---|---|---|---|---|
| [Mint](MINT.md) | 22.3 Cinnamon, SHA/tamanho assinados pelo catálogo de main | [#44572398014](https://github.com/LMhdez/gaslux/actions/runs/44572398014), [PR #233](https://github.com/LMhdez/gaslux/pull/233) | **FAILURE** testemunho encerramento após staging da raiz no COW; Live boot já observado em [#44147851503](https://github.com/LMhdez/gaslux/actions/runs/44147851503) | Instalação Gaslux end-to-end e Windows pós-instalação |
| [Zorin](ZORIN.md) | 18.1 Core, SHA/tamanho no catálogo main | [#44582546627](https://github.com/LMhdez/gaslux/actions/runs/44582546627), [artefacto #14560995967](https://github.com/LMhdez/gaslux/actions/runs/44582546627/artifacts/14560995967) | **SUCCESS** dois boots Zorin isolados; `update-initramfs`, não update kernel | Dual boot no disco Windows e rollback |
| [CachyOS](CACHYOS.md) | ISO 260809 SHA verificado no laboratório, **sem catálogo estável** | [#44571015093](https://github.com/LMhdez/gaslux/actions/runs/44571015093), [artefacto #14556716731](https://github.com/LMhdez/gaslux/actions/runs/44571015093/artifacts/14556716731) | **SUCCESS** `pacstrap` na quinta GPT de Windows COW e arranque mínimo; [#44563479551](https://github.com/LMhdez/gaslux/actions/runs/44563479551) prova update apenas no disco isolado | GRUB partilhado, dual boot, update e rollback in-place |
| [Pop!_OS](POPOS.md) | 24.04 Intel build 20 experimental, SHA da PR #228; método GPG no laboratório | [#44561473570](https://github.com/LMhdez/gaslux/actions/runs/44561473570) | **FAILURE** no `blkid` quinta partição, apesar de Live iniciar | `distinst` com ESP `reuse` sem qualquer formatação, prova total de writes |
| [Q4OS](Q4OS.md) | 6.10 r2 SHA no workflow ISO `dev`, fora do catálogo | [PR #256](https://github.com/LMhdez/gaslux/pull/256), auditoria Calamares da imagem | Contratos da configuração extraída; **sem install** | `installEFIFallback=true` ameaça EFI/BOOT Windows |
| [Bazzite](BAZZITE.md) | OCI Cosign !== ISO Legacy 42 assinada; nenhuma ISO catálogo | [#44576081171](https://github.com/LMhdez/gaslux/actions/runs/44576081171) | **FAILURE** no gate `Custom` e sem Blivet aberto comprovado | Assinatura da ISO, write-set Atomic, Secure Boot manual, dual boot |

**Níveis não intercambiáveis:** metadados da ISO → Live boot → instalação nativa → boot Linux sem ISO → Windows real no mesmo disco → update e dois reboots → recuperação de cada falha; resultados nas células anteriores não se promovem automaticamente ao nível seguinte.

## Autoridade operacional do código actual
Na branch `dev`, [`DistributionBackendPolicy.cs`](https://github.com/LMhdez/gaslux/blob/dev/Installation/DistributionBackendPolicy.cs) permite apenas `mint/linuxmint` e `zorin/zorin` no backend legado. Os [capability validators C#/PowerShell/Python](SHARED_CONTRACTS.md) e [JSON Schema](https://github.com/LMhdez/gaslux/blob/dev/schemas/distribution-capabilities.schema.json) reconhecem os seis perfis, sem os autorizar. O backend actual verifica capacidade `dpkg/update-initramfs/update-grub` em `filesystem.squashfs`, não funciona como Calamares, Archiso/pacstrap, distinst ou Fedora Atomic. Os pontos de reutilização e gatilhos de STOP estão detalhados nos dossiers; os HEADs experimentais são ramos empilhados sujeitos a revisão e não referências imutáveis.

## Limitações desta investigação documental
As ISOs multi-GB **não foram descarregadas/reextraídas nesta sessão**. Uma parte da estrutura da mídia e dos boot flags foi confirmada por ferramentas da própria PR/laboratório no GitHub e documentação upstream, não por segunda execução binária independente. A versão exacta do binário do instalador nas ISOs Mint/Zorin/Pop/Bazzite/Q4OS/Calamares CachyOS e uma API unattended *end-to-end* foram assinaladas **PENDENTE** onde não havia prova. A URL de um workflow não prova que o job completou; verificar sempre jobs e artefactos. Esta PR permanece draft, sem promoção do catálogo e sem testes destrutivos.

## Inventário de PRs e dependências (API GitHub, 2026-11-19)
[IMPLEMENTADO — auditoria de **metadados**] Consulta paginada da API `/repos/LMhdez/gaslux/pulls?state=all`, 255 PRs no repositório: **22 abertas, 15 integradas, 218 fechadas sem merge** na leitura. Esta contagem é de PRs, **não de branches**; não inclui issues sem PR e pode mudar após consulta. Foram identificadas bases/heads de cada PR pela API; não houve leitura linha-a-linha dos patches e logs de todas as 255. Portanto, revisão de código exaustiva é PENDENTE apesar de o inventário de dependências estar feito.

| Família | PRs abertas na leitura | Dependências e cautelas |
|---|---|---|
| Mint | [#204](https://github.com/LMhdez/gaslux/pull/204), [#233](https://github.com/LMhdez/gaslux/pull/233) | #204 baseia-se em `fix/mint-cow-guestfs-tar-stage-20261118`; #233 baseia-se em `test/mint-cow-proof-validation`; comparar antes de integrar |
| Zorin | [#224](https://github.com/LMhdez/gaslux/pull/224) | Base `fix/mint-cow-guestfs-tar-stage-20261118`, incorpora #219 por ancestralidade |
| CachyOS | [#42](https://github.com/LMhdez/gaslux/pull/42), [#56](https://github.com/LMhdez/gaslux/pull/56), [#160](https://github.com/LMhdez/gaslux/pull/160), [#180](https://github.com/LMhdez/gaslux/pull/180), [#205](https://github.com/LMhdez/gaslux/pull/205), [#248](https://github.com/LMhdez/gaslux/pull/248) | #42 apenas Linux; #248 parte de branch COW de primeiro arranque; #205 Ed25519 com branch base distinta. Não agregar sem provar ancestry e contratos |
| Pop!_OS | [#228](https://github.com/LMhdez/gaslux/pull/228), [#232](https://github.com/LMhdez/gaslux/pull/232) | As duas partem de `test/popos-native-six-partition-readonly-handoff-20261119`, com métodos de pesquisa sobrepostos; comparar payloads antes de optar por uma |
| Bazzite | [#214](https://github.com/LMhdez/gaslux/pull/214), [#250](https://github.com/LMhdez/gaslux/pull/250) | #214 Legacy ISO; #250 está empilhada sobre `test/bazzite-custom-radio-selection-cow-20261119`; sem autorizar writes |
| Q4OS | [#231](https://github.com/LMhdez/gaslux/pull/231), [#256](https://github.com/LMhdez/gaslux/pull/256) | #231 Windows/QCOW2; #256 encadeia `feature/q4os-users-evidence-manifest-20261119`; #246/#252 incorporadas por report de comparação de blob |
| Integração/Windows/documentação | [#158](https://github.com/LMhdez/gaslux/pull/158), [#168](https://github.com/LMhdez/gaslux/pull/168), [#175](https://github.com/LMhdez/gaslux/pull/175), [#192](https://github.com/LMhdez/gaslux/pull/192), [#216](https://github.com/LMhdez/gaslux/pull/216), [#217](https://github.com/LMhdez/gaslux/pull/217), [#258](https://github.com/LMhdez/gaslux/pull/258) | #168 visa `main`; #175 e #258 base `dev`; restantes em ramos de testes empilhados. Nunca fazer merge por semelhança do título |

A [PR #7](https://github.com/LMhdez/gaslux/pull/7) foi integrada em `dev`; [issue #3](https://github.com/LMhdez/gaslux/issues/3) permanece release gate. Antes de qualquer cherry-pick, confirmar status actual, `merge_base`, blobs exactos, alterações sobrepostas, HEAD dos testes e documentação de recuperação. Não reabrir ou fechar automaticamente PRs em investigação documental.
