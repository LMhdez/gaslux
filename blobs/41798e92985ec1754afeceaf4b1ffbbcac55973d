# Q4OS — ONE-SHOT backend dossier

> **Atualização de navegação (22-11-2026):** este dossier mantém a análise histórica de 19-11. Revalidar HEADs, PRs/merges, media e artefactos antes de usar as propostas. Ver [histórico e instruções por agente](../AGENT_HISTORICAL_PLAYBOOK.md), [índice GitHub Actions/VM](../CI_VM_EVIDENCE_INDEX.md) e [contratos partilhados](SHARED_CONTRACTS.md). Propostas antigas de criação de branch/PR não substituem a regra atual de reutilização e consolidação; testes QEMU descartáveis têm autorização delimitada em [AGENTS](../../AGENTS.md).

**Revisão:** 2026-11-19. **Maturidade:** EXPERIMENTAL / PENDENTE: não autorizado para catálogo estável. Ver [contratos gerais](SHARED_CONTRACTS.md). **Não usar este documento como autorização de escrita.**

**Nota de integração 2026-11-21:** os mapas, evidências, schema e workflow ligados neste dossier permanecem no commit de investigação da PR #258. Não fazem parte desta extração documental para `dev`; os links estão fixados ao SHA original e não atestam execução em `dev`.

**Bloqueio Summary — 2026-12-25 07:57 UTC:** a [revisão](https://github.com/LMhdez/gaslux/pull/258#issuecomment-8060116273) do candidato `0c466e019a79f76eb1a0b43c7ae4225714d3f783` identifica criação/escrita antes da validação de ownership e snapshot e overlay guest gravável; não integrar nem iniciar VMs até demonstrar criação, identidade e snapshot seguros antes de mutação. A assinatura upstream não foi comprovada e não houve nova validação visual. A ausência dos artefactos históricos não demonstra expiração.

**Candidato isolado — 2026-12-25 05:15 UTC:** [`2d478ff9113f16e912f203663e7e0262858ff50b`](https://github.com/LMhdez/gaslux/commit/2d478ff9113f16e912f203663e7e0262858ff50b) inclui correções revistas, incluindo identidades distintas de schema; a [revisão](https://github.com/LMhdez/gaslux/pull/258#issuecomment-8056868542) não encontrou problemas significativos na correção da colisão. A [CI Linux 51730111581](https://github.com/LMhdez/gaslux/actions/runs/51730111581) passou no código `760bd7022e14521f494b348eb4cf2d3dab1e2856`; o commit seguinte altera apenas documentação. O crosscheck continua a exigir artefactos de [44641233701](https://github.com/LMhdez/gaslux/actions/runs/44641233701), cujo endpoint retornou `total_count=0`; não houve nova validação visual. [#258](https://github.com/LMhdez/gaslux/pull/258) permanece draft em `590941206186ad07207b60cea016781d47f5d5ec`, separada do candidato. Gates e catálogo estável permanecem inalterados.

**Reconciliação histórica de #258 — observação 2026-12-25 02:58 UTC:** o [mapa original](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/docs/distro-backends/boot-maps/q4os.md) descreve um laboratório Q4OS 6.10 r2 em QEMU/OVMF, sem instalação. O [workflow da execução](https://github.com/LMhdez/gaslux/blob/91ed606c56a680619847fc6758fcf405731255b2/.github/workflows/q4os-ui-repro-2vm.yml) fixava o harness `6b6d5521dbd4c2c26712fb57cb6ae5b29e0c69bb` e o SHA-256 de ISO `1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d`; essa comparação com hash fixado não demonstra assinatura upstream. A [execução 44641233701](https://github.com/LMhdez/gaslux/actions/runs/44641233701), HEAD `91ed606c56a680619847fc6758fcf405731255b2`, terminou com sucesso nos dois jobs que descrevem navegação até Users sem instalar. A [verificação separada 44643805955](https://github.com/LMhdez/gaslux/actions/runs/44643805955), HEAD `dd19f526ea68322ea424fcac794ebd1eb7569ee2`, e o [ensaio 44648406729](https://github.com/LMhdez/gaslux/actions/runs/44648406729), HEAD `0a7cd7cd21e53ac09f6ec77db45d93e818e93853`, também terminaram com sucesso.

O mapa associa incorretamente o sucesso inicial à [execução 44640026059](https://github.com/LMhdez/gaslux/actions/runs/44640026059): esta terminou **failure** nos dois jobs. Os endpoints de artefactos das três execuções bem-sucedidas retornaram zero artefactos na observação; não se revalidaram os PNGs, o conteúdo da ISO ou os resultados visuais a partir dos originais. A alegação histórica de `prompt-install=false` e `installEFIFallback=true` na ISO permanece um alerta de investigação, não uma verificação atual nem autorização para interagir com Calamares ou uma ESP. A evidência não prova instalação, arranque instalado, Windows, actualizações ou rollback. O mapa e os restantes trabalhos exclusivos continuam na #258; esta nota não os substitui.

**Observação de 24-12-2026 UTC:** [#628](https://github.com/LMhdez/gaslux/pull/628), HEAD `9f74dc28417dca4a1128cab9bb0abfd30a12f28a`, permanece draft e extrai apenas contratos offline de #351. O [job Linux](https://github.com/LMhdez/gaslux/actions/runs/51598151559/job/159479952927) passou 67 testes sintéticos no merge de PR `a713809e2b4c443d975c59ea5aa1b2e70c10a0df` com base `40436377e11b5f5f6cc436e774319204e26bf88f`; não valida uma composição posterior. Comparar o caminho de backing com a ISO não vincula o inode montado ao medido; corridas transitórias e antepassados permanecem fora da prova. Não houve montagem real nesta execução, boot ou recuperação. #351, #345, #338 e #318 preservam trabalho não incorporado e não são declaradas redundantes.

**Correção de estado verificada em 2026-12-24 17:14 UTC:** #628 foi integrada por [#632](https://github.com/LMhdez/gaslux/pull/632) em `dev` no commit `81b4e86c93fe59ebf4b8e47d70310f96478c92f9` (HEAD da fonte #628: `9f74dc28417dca4a1128cab9bb0abfd30a12f28a`). Os checks da PR #628 passaram no HEAD próprio; são contratos sintéticos/deny-only, não prova de ISO autenticada, montagem, boot ou recuperação. A [issue #558](https://github.com/LMhdez/gaslux/issues/558) permanece aberta. Q4OS continua experimental e fora do catálogo estável.

**Verificação upstream e contratos #558 — 2026-12-25 UTC:** confirmado que o Q4OS **não publica assinaturas GPG destacadas** para ISOs (fórum oficial `viewtopic.php?id=6390`, 04-12-2026: *"task in progress"*; apenas `md5sum.txt` e metadados SHA-256 HTTPS no SourceForge). Em 24-12-2026 foi lançado `q4os-6.11-x64.r2.iso` (`1847296000` bytes via HEAD, SHA-256 `b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0`); `q4os-6.10-x64.r2.iso` devolve HTTP 404 em `/stable/`. Nenhum ISO foi descarregado/hashed localmente nem houve boot/instalação. Os contratos de proveniência (#558) e adaptador Calamares (BIOS/MBR e UEFI/GPT, `installEFIFallback=false`, update e rollback) estão em `assets/live/gaslux_q4os_preflight.py` e `assets/live/gaslux_q4os_calamares_adapter.py`. Auditoria PRs: `#351`/`#345` já endurecidas em `dev`; `#338`/`#318`/`#299`/`#266` mantêm trabalho QEMU/QMP/boundary fora de `dev` pendente de Safety; `#231` obsoleta/em conflito.

## 1. Resumo executivo e estado
Teste QMP teclado com Windows DVD bloqueado no prompt não demonstra Windows Setup; não repetir esperas cegas. O objectivo é uma instalação nativa automatizada ao lado do Windows, com prova independente dos dois boots e recuperação. Compatibilidade upstream não equivale a suporte validado no Gaslux.

## 2. Fontes oficiais, versões e proveniência
- [Origem oficial/media](https://q4os.org/downloads1.html) — versão/release: **não fixada no catálogo estável**. [DOCUMENTADO como endereço de referência; revalidar disponibilidade, conteúdo e assinatura na data da execução.]
- [Documentação upstream](https://q4os.org/dqa014.html) — instruções gerais, não aprovação de boot sem USB. [DOCUMENTADO; verificar versão, data e parâmetros antes de automatizar.]
- [Configuração Gaslux main](https://github.com/LMhdez/gaslux/blob/main/release-config.json) — não contém esta distribuição. [IMPLEMENTADO]
- [Arquitectura Gaslux](https://github.com/LMhdez/gaslux/blob/dev/docs/ARCHITECTURE.md), [matriz multidistro](../MULTIDISTRO_PLAN.md) e [PR multidistro #7](https://github.com/LMhdez/gaslux/pull/7). [IMPLEMENTADO/critério documental]
- PRs/threads experimentais relacionadas: [#59](https://github.com/LMhdez/gaslux/pull/59), [#207](https://github.com/LMhdez/gaslux/pull/207), [#210](https://github.com/LMhdez/gaslux/pull/210), [#220](https://github.com/LMhdez/gaslux/pull/220), [#226](https://github.com/LMhdez/gaslux/pull/226). **Consultar HEAD, estado de merge, logs e branches antes de reutilizar.**
- Evidência histórica de CI para contexto: [Actions](https://github.com/LMhdez/gaslux/actions/runs/44476677560); a existência ou êxito do workflow não certifica todas as etapas. [PENDENTE: rever job e artefactos exactos.]

## 3. Arquitectura de arranque
**Estratégia:** GRUB BIOS/EFI conforme a ISO e instalação nativa; rever actualizações e localização exacta da instalação. **Modo:** BIOS/MBR e UEFI/GPT a provar para mídia/versão; sem provas de end-to-end.
[DOCUMENTADO/pendente por mídia] Em BIOS o arranque envolve MBR/PBR, BCD e eventual cadeia GRUB; em UEFI começa em entradas NVRAM/ESP, sem sobrepor `EFI/Microsoft`. Os caminhos são mutuamente distintos. Recusar associações firmware/tabela não ensaiadas. Não alterar chaves Secure Boot ou privilégios de arranque automaticamente.

## 4. Estrutura, identidade e autenticação da ISO
- Artefacto: `PENDENTE: identificar ISO Live/Install oficial fixada`.
- SHA-256 fixado: `PENDENTE`; tamanho exacto: `PENDENTE` bytes. [PENDENTE — não inventar valor nem usar versão móvel].
- Investigar *na versão exacta* mapa ISO9660, El Torito BIOS, EFI image/BOOTX64.EFI, localização de kernel e initramfs, squashfs/stage2, ficheiros de configuração e `os-release`, manifestos e cadeia de assinatura. Registar comandos de leitura e hashes dos ficheiros internos depois de autenticar a ISO. [PENDENTE até análise de artefacto]
- Distinguir ISO Live, instaladora, netinstall e imagem especializada; não presumir layout constante nem nome dos componentes entre releases.

## 5. Sequência Windows → Linux sem USB
1. [IMPLEMENTADO — padrão Gaslux] Validar Windows, disco, firmware, encriptação, WinRE/BCD, assinatura do catálogo e posse da transacção.
2. [PENDENTE de ensaio específico] Autenticar ISO, mapear todos os ficheiros de arranque internos e provar que kernel/initramfs acedem à ISO ou ao staging no primeiro reboot. Comparar loopback GRUB, extração controlada de kernel/initramfs e cadeia EFI própria: seleccionar apenas método comprovado pela versão exacta. **Parâmetros de kernel/IDs: PENDENTE**; nunca fabricá-los.
3. [IMPLEMENTADO — arquitectura] Preparar rollback durável ANTES do primeiro shrink/EFI/BCD; publicar plano autenticado e checkpoint; preservar loader Windows.
4. [PENDENTE] Arrancar Linux Live real (SeaBIOS ou OVMF conforme gate), verificar identidade da mídia, serial/GUID/offsets, montagens read-only e handoff, antes de qualquer escritor.
5. [PENDENTE] Executar instalador nativo com target possuído, depois primeiro boot sem ISO e reentrar Windows com prova independente.
6. [BLOQUEADO] Se falta driver de FS no initramfs, ISO invisível, BootNext sem recuperação, Secure Boot incompatível, identidade divergente ou Windows encriptado sem autorização segura: abortar sem escrita.

## 6. Instalador nativo e automação
**Instalador:** Calamares SE estiver realmente na ISO verificada, caso contrário instalador nativo que a edição efectivamente forneça.
**Mecanismo previsto:** Distinguir instalador Windows-in-folder de instalação nativa particionada; inspeccionar conteúdo e CLI/config do Calamares exacto antes de autorizar gravações.
[INVESTIGAR] Ler fontes upstream/versão binária efectiva, argumentos ou API suportados, modo unattended, ficheiros YAML/JSON/scripts declarados, mapeamento de contas/UID, locale, teclado, fuso horário, password hashing e grupos, pacote manager, formatos root/ESP e tratamento de erros. Não usar cliques por coordenadas sem estado observável: identificar janelas/elementos e pré/pós-condições; qualquer click manual não é estratégia de produção unattended. Não escrever um pseudo-instalador que só copia raiz Live.

## 7. Particionamento e protecção de Windows
[CONTRATO] Capturar disk serial, firmware, tabela e sector real; comparar GUIDs/assinatura, início/tamanho exacto em bytes e todas as partições; possuir explicitamente cada intervalo afectado. Nunca mudar ESP/EFI Windows, OEM, Recovery, WinRE, BCD, BitLocker/Device Encryption ou discos não seleccionados. MBR: validar quatro slots, primária activa, partição estendida/lógicas/EBR e endereçamento; recusar qualquer cadeia EBR sem método testado. GPT: validar primária/secundária, GUIDs, ESP, NVRAM e limite do resize. Segundo disco exige o mesmo nível de identificação e prova de boot. [BLOQUEADO quando não comprovado]

## 8. Configuração instalada e primeiro boot
Verificar ID Q4OS, root UUID, GRUB e Windows; instalar nativamente na VM e reiniciar sem ISO. [PENDENTE — exigir evidência de comandos executados no convidado, versões e verificações independentes] Aplicar locale, teclado, timezone, password e permissões de forma transaccional; verificar também instalação real de pacotes, serviços, fstab por UUID e root montada. Sem ISO montada no boot de aceitação.

## 9. Bootloader, kernel e manutenção
GRUB BIOS/EFI conforme a ISO e instalação nativa; rever actualizações e localização exacta da instalação. Manter Windows Boot Manager intacto, cópias EFI/boot code apenas onde a transacção detenha posse, e entradas Windows válidas. Revalidar entradas e hashes antes/depois da instalação e de cada update de kernel/loader. Hooks APT/dpkg de Mint/Zorin não são transferíveis sem adaptação a pacman, distinst ou Atomic. [PENDENTE — prova por distro]

## 10. Actualizações e desinstalação
Testar upgrade de pacotes, regeneração de initramfs, kernel novo, loader novo, reboot Linux, reboot Windows e operação de remoção. Backup imutável de EFI/BCD/MBR/NVRAM e ownership por transacção; a desinstalação não pode apagar um artefacto partilhado/unowned. Reinicializar a verificação Windows/WinRE após remoção. [PENDENTE — não inferir de update numa raiz Linux isolada]

## 11. Recuperação e rollback
Antes da mutação: baseline geométrico/WinRE/BCD/ESP ou MBR, encriptação, estado boot, hashes, snapshot de VM e recovery runtime. Em cada fase: checkpoint durável; em falha, compensação inversa apenas sobre recursos possuídos, revalidar disco e sector, recuperar arranque e medir o Windows após reinício verdadeiro. Queda de energia e falha parcial EFI/rede são testes obrigatórios. Sem arranque Windows e comparações de integridade não existe rollback COMPROVADO. [BLOQUEADO para hardware real]

## 12. Código Gaslux reutilizável
[IMPLEMENTADO — caminhos confirmados pela documentação do projecto; conferir conteúdo/ref de cada um] `Installation/` (plano/ledger), `Scripts/modules/` (PowerShell, storage/rollback), `Scripts/uefi/`, `assets/live/` (verificação/handoff/first boot), `schemas/`, `iso-tools/`, `Libertix.Tests/`, `PowerShell.Tests/`, `auto_tests/`. Preservar o fluxo Mint/Zorin e separar módulos específicos da família Linux.

## 13. PRs, branches e commits a reutilizar
#59, #207, #210, #220, #226. Resolver IDs, HEADs, base empilhada e diffs efectivos no momento da implementação; não aplicar commits de PR antigos cegamente. A PR #7 foi integrada em `dev`; `main` não contém necessariamente o mesmo `AGENTS.md`. Reaproveitar somente partes cujo comportamento foi confirmado e não duplicar guardas.

## 14. Problemas conhecidos e causas
Teste QMP teclado com Windows DVD bloqueado no prompt não demonstra Windows Setup; não repetir esperas cegas. Problemas gerais: parâmetros de initramfs desconhecidos, Windows ISO/UEFI prompt, discos que mudam de ordem, entrada NVRAM que não persiste, partição estendida difícil de compensar, confiança Secure Boot incompleta, instaladores que reformatam ESP/Windows por defeito. A causa exacta de uma falha é PENDENTE até log + reprodução + commit.

## 15. Soluções tecnicamente verificadas vs. hipóteses
[IMPLEMENTADO] Existem protecções de plano, state ledger, catálogo assinado e caminhos firmware Gaslux (ver ARCHITECTURE). [PENDENTE] A adaptação ao instalador Q4OS e estratégia USB-free do artefacto exacto não estão comprovadas nesta investigação. Não confundir existência de scripts com execução de instalação nativa.

## 16. Matriz de compatibilidade
| Ambiente | Compatibilidade no Gaslux | Gate |
|---|---|---|
| Windows 10 BIOS/MBR | PENDENTE | slots/EBR/sector real/MBR/PBR/BCD |
| Windows 10 UEFI/GPT | PENDENTE | ESP/NVRAM/BCD/WinRE/Windows boot |
| Windows 11 UEFI/GPT | PENDENTE | TPM/BitLocker/ESP/WinRE/Secure Boot |
| Segundo disco | PENDENTE | serial real e BootOrder independente |
| Secure Boot | PENDENTE conforme versão e chaves de firmware | prova de loader instalado, sem enrollment manual |
| BIOS/GPT ou UEFI/MBR | BLOQUEADO sem teste explícito | nunca converter automaticamente |

## 17. Testes existentes e evidências
- [Actions histórica](https://github.com/LMhdez/gaslux/actions/runs/44476677560): **COMPROVADO somente para as verificações que o job e os artefactos realmente contêm**, e sujeito a revalidação do HEAD actual.
- [ISSUE #3](https://github.com/LMhdez/gaslux/issues/3) indica gates não resolvidos; PRs citadas acima oferecem trabalho experimental, não prova universal.
- [PENDENTE] Associar manifesto de artefactos, digest, SHA exacto do workflow e nível de evidência (fixtures vs Live vs instalado vs dual boot vs rollback).

## 18. Testes adicionais obrigatórios
Lint/documentação e contratos C#/Pester/Python/Bash; autenticação ISO offline; VM descartável com ISO real; primeiro boot sem ISO; Windows 10 BIOS/MBR onde elegível, Windows 10 e 11 UEFI/GPT; disco único/segundo disco, partições complexas, Secure Boot admissível; update/reboot de kernel e loader; reinstall/uninstall; falhas de hash, disco permutado, ISO truncada, rede ausente, SIGKILL/power-cut e recovery BCD/WinRE. Escritas somente em VM autorizada, sem discos host. [PENDENTE]

## 19. Plano incremental de implementação
(1) Confirmar HEAD e upstream/media fixada; (2) automatizar inspecção read-only + hashes; (3) testes negativos dos gates; (4) validar handoff em Live; (5) autorizar escritor apenas sobre VM com snapshot e identidade comprovada; (6) executar instalador real; (7) provar primeiro boot sem ISO; (8) dual boot Windows; (9) update e reboot; (10) rollback completo; (11) revisão humana. Cada etapa deve deixar evidência ligada a commit, run, artefactos e manifestos; nunca continuar numa falha.

## 20. Critério objectivo de estabilidade
Não basta existir ISO/hash válido, CI verde, Live boot ou raiz extraída. Requer ISO oficial autenticada, instalação nativa de Q4OS numa VM descartável Windows realmente instalado, boot Linux e Windows independentes, kernel/bootloader actualizados, Windows WinRE/BCD/ESP preservados, uninstall e rollback completos, incluindo injecção de falhas e testes negativos dos layouts suportados. Hardware só depois de backup/restauro sob autorização explícita.

---

## Anexo técnico — Q4OS 6.10 r2, Calamares nativo e risco EFI fallback (19-11-2026)

### Versão de ISO real e proveniência
[IMPLEMENTADO em `dev`, fora do catálogo estável] [`.github/workflows/gaslux-q4os-official-iso.yml`](https://github.com/LMhdez/gaslux/blob/dev/.github/workflows/gaslux-q4os-official-iso.yml) fixa a ISO **Q4OS 6.10 r2 x64**, URL `https://downloads.sourceforge.net/project/q4os/stable/q4os-6.10-x64.r2.iso`, SHA-256 `1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d`. A página [SourceForge do artefacto](https://sourceforge.net/projects/q4os/files/stable/q4os-6.10-x64.r2.iso/download) divulga o digest; o workflow verifica tamanho **por intervalo** (entre 1,5 e 3 GB), não grava tamanho exacto fixado. [PENDENTE] Registar tamanho exacto e assinatura upstream independente (se existir) antes de atribuir nível de trust para release. Não está em `release-config.json`.

[DOCUMENTADO/IMPLEMENTADO a partir da ISO de laboratório] O workflow lê a ISO `ro`, localiza `live/*.squashfs`, extrai `etc/os-release` com **ID=debian**, VERSION_ID=13, além de marcador Q4OS separado; o facto de `ID != q4os` é esperado nesta edição. O [`gaslux_q4os_preflight.py`](https://github.com/LMhdez/gaslux/blob/dev/assets/live/gaslux_q4os_preflight.py) valida ID Debian 13 e `q4os_version`, mas explicita `q4osIdentityBoundToIso=false` sem a ligação criptográfica ao payload. Diferenciar média [Live vs instalação nativa](https://q4os.org/downloads1.html) e WinSetup/instalação em pasta Windows: o WinSetup não prova particionamento nativo.

### Boot exacto de laboratório e instalador identificado
[IMPLEMENTADO em PR #256] [`gaslux_q4os_calamares_gui_laboratory.sh`](https://github.com/LMhdez/gaslux/blob/6b6d5521dbd4c2c26712fb57cb6ae5b29e0c69bb/auto_tests/tools/gaslux_q4os_calamares_gui_laboratory.sh) monta a ISO em leitura e exige exactamente um `live/vmlinuz-<versão>` e `live/initrd.img-<versão>`. Gera GRUB EFI de laboratório que procura kernel com `search --no-floppy --file` e usa `boot=live components` com consola série. Isso foi concebido para QEMU/OVMF, **não** constitui caminho de boot Windows sem USB já aceite. [PENDENTE] Registar conteúdo ISO El Torito, GRUB, EFI/BIOS e drivers NTFS/staging no initramfs real da versão.

[IMPLEMENTADO — auditor de configuração extraída] [`assets/live/gaslux_q4os_calamares_policy.py`](https://github.com/LMhdez/gaslux/blob/6b6d5521dbd4c2c26712fb57cb6ae5b29e0c69bb/assets/live/gaslux_q4os_calamares_policy.py) valida configuração da ISO 6.10 com `etc/q4os_version=6.10-deb13u1`, ficheiros `/etc/calamares/settings.conf` e `/etc/calamares/modules/{partition,unpackfs,mount,fstab,bootloader,grubcfg,users,packages,displaymanager}.conf`. A execução real de Calamares passa por `partition → mount → unpackfs → q4oshook2 → grubcfg → bootloader → q4oshook3 → packages → initramfs → q4oshook5 → umount`, entre outras etapas; a origem da cópia é **`/run/live/medium/live/filesystem.squashfs`**, root `ext4`, ESP `/boot/efi`, gestor de pacotes `apt`, e `grubInstall=grub-install`. Esta descrição está ligada ao auditor específico da ISO e **não implica que Calamares já tenha sido autorizado ou executado**. [PENDENTE] Enumerar versão executável Calamares, GUI object IDs e argumentos de automação real sem partir do pressuposto de que clicks fixos servem.

### Risco confirmado por configuração: substituição de EFI/BOOT
[BLOQUEADO até mitigação demonstrada] O auditor identifica `installEFIFallback=true` na configuração do bootloader nativo da ISO. Executar Calamares directamente numa ESP Windows partilhada **poderia sobrescrever `EFI/BOOT/BOOTX64.EFI`**, mesmo sem tocar em `EFI/Microsoft`. Um instalador seguro tem de desligar/encapsular o fallback de forma verificável, manter checksums EFI antes/depois e usar apenas artefactos com ownership. `windowsEspFallbackWriteAuthorized=false` é a política do auditor. Não basta preservar `bootmgfw.efi`.

### Caminho gráfico já investigado
[IMPLEMENTADO — GUI lab, sem escritor] [PR #256](https://github.com/LMhdez/gaslux/pull/256), HEAD `6b6d5521dbd4c2c26712fb57cb6ae5b29e0c69bb`: os gates `GASLUX_Q4OS_LAUNCH_INSTALLER`, `ADVANCE_WELCOME`, `ADVANCE_LOCATION`, `ADVANCE_KEYBOARD`, `SELECT_SOFTWARE`, `ADVANCE_SOFTWARE`, `ADVANCE_PARTITIONS`, `NATIVE_COW_VIEW_ONLY` exigem pré-condições encadeadas e ecrãs verificados com VNC/OCR. Os passos são observação condicionada, **não instalação**. A PR #256 consolida hardening dos manifestos de evidência contra symlinks via `O_NOFOLLOW`/`O_DIRECTORY`, não executa Calamares sobre Windows. Investigar object IDs reais via Calamares e introspecção; na ausência de API unattended confiável, BLOQUEADO.

### Próxima execução e critérios de paragem
1. Repetir ISO 6.10 com SHA fixo, extrair os ficheiros Calamares para auditoria read-only e ligar hashes de cada módulo ao ISO certificado.
2. Determinar a alteração controlada `installEFIFallback=false`/método de boot que não escreva caminhos Windows ou EFI fallback sem autorização; testar fail-closed em fixtures e QEMU ESP sintética, **sem alterar ESP Windows**.
3. Mapear as páginas Welcome→Location→Keyboard→Software→Partitions→Users→Summary e identificadores/validadores da UI, com prova screenshot/manifesto por transição. Não usar coordenadas absolutas como API estável.
4. Apenas com write-set autenticado e recuperação preparada, autorizar Calamares numa VM descartável com Windows real; validar boot de ambos e WinRE/BCD/EFI, updates/reinstalação/desinstalação/rollback in-place.
5. Em caso de instalador tentar criar novo layout, escrever fallback EFI, tocar OEM/Recovery ou falhar identidade de disco, **STOP**. O hash ISO por si só não autoriza um disco.

---

### Sequência verificável de cliques e validadores da GUI Q4OS (apenas VM de ensaio)
[IMPLEMENTADO em `auto_tests/tools/gaslux_q4os_calamares_gui_laboratory.sh`, PR #256, linhas 338–510] Cada transição parte de um PNG capturado por VNC, comparação `changed-centre`, `visual_gate` de identidade da página e, se aplicável, SHA de origem. **As coordenadas abaixo são exclusivas da resolução/gráfico da VM do ensaio; não constituem uma API estável nem comandos para o utilizador.**

| Pré-estado identificado | Ponto VNC ensaiado (x,y) | Acção apenas permitida | Pós-condição exigida |
|---|---:|---|---|
| Modal do primeiro arranque Q4OS | (585,391) | `OK`, condicionado ao SHA exacto do modal | Modal desapareceu; recapturar e validar desktop |
| Desktop com welcome fechado | (948,93) fechar e (57,39) duplo clique | Fechar janela e abrir launcher da instalação | `after-close` confirma ícone; novo frame central |
| Calamares Welcome | (1002,644) | `Next` | `calamares-location` no screenshot seguinte |
| Calamares Location | (1002,644) | `Next` | `calamares-keyboard` |
| Calamares Keyboard | (1002,644) | `Next` | `calamares-software-unselected` |
| Calamares Software | (392,166) | Seleccionar **Q4OS Desktop** | `calamares-desktop-selected` |
| Calamares Software seleccionado | (1002,644) | `Next` | `calamares-synthetic-cow-partitions`, só VM |
| Calamares Partitions **em GPT COW totalmente sintética** | (334,280) | Activar **radio Erase disk para mera observação** — absolutamente proibido em Windows/host | `changed-centre` e `calamares-synthetic-cow-partitions-selected` |
| Partitions com COW sintético autorizado | (1002,644) | `Next` abre Users **sem instalar** | `calamares-users`, sem introduzir credenciais |

O laboratório **nunca** clica `Install`, `Done`, confirmação de formatação nem cria utilizador; o último passo captura o ecrã Users e deixa `GASLUX_Q4OS_CALAMARES_USERS_VIEW_VERIFIED=PASS`. O radio `Erase disk` só existe nesta fixture descartável **com prova da identidade do disco sintético e garantia de que o instalador não executou jobs**: nunca copiar para uma cadeia Windows. A aplicação Gaslux tem de controlar a UI por identidade do elemento/estado e cancelar perante ecrãs desconhecidos, mesmo com screenshot e coordenadas válidas. **COMPROVADOS:** hashes SHA-256 dos screenshots por fase, publicados nos dois artefactos e no mapa; **PENDENTES** IDs de widget Qt/Calamares, que não estão publicados como contrato de produção; futura automação deve usar API unattended ou introspecção robusta, não estes pixels.

---

## Investigação operacional — ISO Q4OS real e duas VMs independentes (20-11-2026)

**COMPROVADO:** o [workflow original de duas VMs #44641233701](https://github.com/LMhdez/gaslux/actions/runs/44641233701) obteve **9 estados e 8 transições visuais por VM** (sucesso de ambas), no instalador Calamares **`1:3.3.14-deb13.1.3`** realmente presente no SquashFS da ISO oficial Q4OS 6.10 r2. A ISO, com SHA-256 `1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d`, mede **1 851 392 000 bytes** nas duas VMs. Não se executou qualquer job Calamares `partition` nem `Install`; só uma imagem GPT inteiramente sintética, descartável e própria foi anexada em QEMU/OVMF.

- [Mapa operacional dos controlos e transições](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/docs/distro-backends/ui-maps/q4os.json), com estado, ação, coordenada do **lab** e hashes de cada PNG real em ambas as VMs.
- [Manifesto de evidências](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/docs/distro-backends/evidence/q4os-manifest.json), estado `two-vm-verified`.
- [Boot-map e análise dos módulos do instalador da ISO real](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/docs/distro-backends/boot-maps/q4os.md), incluindo `prompt-install: false`, `installEFIFallback: true` e **paragem obrigatória antes do botão Install**.
- [VM 1, artefacto #14587306682](https://github.com/LMhdez/gaslux/actions/runs/44641233701/artifacts/14587306682); [VM 2, artefacto #14586773677](https://github.com/LMhdez/gaslux/actions/runs/44641233701/artifacts/14586773677), com PNGs/relatórios, módulos Calamares extraídos, série e manifestos SHA.
- [Validação independente #44643805955](https://github.com/LMhdez/gaslux/actions/runs/44643805955), [artefacto #14587637863](https://github.com/LMhdez/gaslux/actions/runs/44643805955/artifacts/14587637863): relê os dois artefactos originais, recalcula SHA, compara as regiões RGB e valida oito transições por VM. Inclui caixas de palavras OCR com confiança (449 e 457 candidatos), **não** identificadores Qt/acessibilidade.
- [Schemas e testes](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/schemas/distro-ui-map.schema.json) e [workflow de contratos](https://github.com/LMhdez/gaslux/blob/9b434a6a2b96b7a02fded73eb2ef66753bddde5d/.github/workflows/q4os-ui-contracts.yml) verificam estados, referências de provas e negativas sem criar falsa estabilidade.

**Bloqueio concreto adicional:** as duas VMs do [ensaio #44646209124](https://github.com/LMhdez/gaslux/actions/runs/44646209124) abriram realmente o ecrã **Summary** com conta fictícia em RAM e pararam antes de `Install`, mas a sua validação automática falhou *fail-closed* porque a janela mudou de posição vertical de Users para Summary. Os screenshots originais desse ensaio permitiram identificar novas regiões de Summary e corrigir a validação sem relaxar a identidade visual. **PENDENTE** repetir/confirmar este décimo estado com dois artefactos aceites pelo gate actualizado; não acrescentar um nono passo verificado ao mapa inicial até isso acontecer.

**Não medidos:** IDs Qt/AT-SPI, escala real da interface, duração por transição inicial, assinatura GPG upstream da ISO, cadeia Windows → Linux sem USB, escrita restrita ao Linux, boot dual Windows/Q4OS, upgrades e rollback in-place. O ensaio da GUI não constitui autorização para chamar Calamares em discos com Windows.

---

## ONE-SHOT EXECUTION PLAYBOOK
**Pré-requisitos exactos:** acesso GitHub conta LMHDEZ, HEAD `dev` confirmado, `AI_POLICY.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/distro-backends/SHARED_CONTRACTS.md`, mídia oficial e digest/assinatura validados; runner VM descartável com QEMU/SeaBIOS/OVMF conforme firmware e snapshot recuperável. Sem estes elementos, STOP.

**Branch recomendada:** `feature/q4os-native-backend-verified` a partir do HEAD revisto de `dev`, evitando branches empilhadas obsoletas. **PRs candidatas:** #59, #207, #210, #220, #226. Verificar SHA/head/diff antes do cherry-pick.

**Ficheiros a inspeccionar e possivelmente alterar apenas numa futura PR funcional:** `Installation/`, `Scripts/modules/`, `Scripts/uefi/`, `assets/live/`, `schemas/`, adaptadores de distro e testes. **Não alterar sem gates:** `release-config.json` estável, `EFI/Microsoft`, boot Windows, partições alheias, assinaturas/catálogo e contratos Mint/Zorin.

**Interfaces obrigatórias:** preflight tipado → catálogo assinado/ISO validada → plano e ledger duráveis → handoff autenticado → provisioning de target possuído → instalador nativo → bootloader da distribuição → first-boot evidence → verificação Windows → manutenção/uninstall/rollback.

**Execução faseada e testes:** primeiro `ruff check`, `pytest`, `dotnet test`, Pester e ShellCheck conforme workflows existentes e HEAD; verificar nomes e argumentos reais dos workflows antes de executar. Seguidamente lançar apenas workflow explicitamente autorizado com VM descartável, snapshot e hash. Sucesso de cada fase exige relatório de identidade, logs independentes e hashes; nunca métricas auto-reportadas. A lista de workflows experimentais nas PRs #59, #207, #210, #220, #226 é *candidata*, não comando autorizado.

**Falhas previsíveis/correcções:** assinatura errada → descartar a imagem; root ISO não visível → corrigir initramfs/handoff antes de escrever; UUID errado → bloquear; ausência de slot MBR → bloquear, não mexer em EBR; instalador tenta reformatar ESP/Windows → bloquear; bootloader incompleto → restaurar só ficheiros possuídos e confirmar Windows; update altera entrada Windows → reverter com checkpoint e negar sucesso.

**Interrupção obrigatória:** qualquer geometria, hash, conta, firma/assinatura, Secure Boot, propriedade, WinRE/BCD ou estado de recuperação não comprovado; Windows sem boot validado; tentativa de usar disco físico; parâmetros, caminhos de ISO ou opções unattended desconhecidos.

**Provas de conclusão:** SHA commit, PR, workflow/run, artefactos e respectivos SHA-256, cadeia de assinatura upstream, serial/GUID/offsets, pré/pós Windows BCD/WinRE/EFI/MBR, arranques Linux e Windows pós-instalação e pós-update, remoção, rollback e relatório independente. **Nunca declarar estável sem a matriz completa.**

<<<<<<< HEAD

## Update 2026-12-30 UTC: lab-only kernel baseline for the Secure Boot update test

Run `52620094942` (`gaslux-q4os-live.yml`, PR #763 head `a86195ec`) booted the installed target with `SecureBoot=1` and `SetupMode=0`. However, the installer had already installed the newest `linux-image-cloud-amd64` (`6.12.122-1`), so the APT update changed no boot-chain package. `gaslux_q4os_vm_lifecycle.py --baseline-kernel-version` (workflow input `baseline_kernel_version`) makes the lab seed's `run_logged` wrapper pin an older authenticated Debian kernel (`6.12.117-1`) in the disposable target, verify that it was installed, and remove the pin before the update. The shared `gaslux-q4os-install.sh` is unchanged. Container APT evidence and its limits are in [SECUREBOOT-MULTIDISTRO-01](../SECUREBOOT-MULTIDISTRO-01.md). The focused VM run has not been executed.


## Update 2026-12-30 UTC (later): run 52644916667 and owned-shim rollback fix

[Run 52644916667](https://github.com/LMhdez/gaslux/actions/runs/52644916667) (dispatch, head `0f1c14a8`, baseline `6.12.117-1`, from the artifact):
- The target booted through the owned shim entry with `SecureBoot=1`, `SetupMode=0` and lockdown. The running kernel was the live image's generic `6.12.122+deb13-amd64`, not the pinned baseline.
- APT upgraded `linux-image-cloud-amd64` from `6.12.117-1` to `6.12.122-1`.
- The post-update reboot ran `6.12.122+deb13-cloud-amd64` under Secure Boot.
- Rollback refused its own entry (fail-closed, nothing deleted). The cause was that `rollback_q4os_efi_or_die` matched only `grubx64.efi`, while the signed-chain entry and the owner marker use `shimx64.efi`.

Fix: `gaslux-q4os-install.sh` now matches the validated `owner_loader`. It also requires the independently resolved mounted ESP (partition number, PARTUUID, disk GPT GUID, start sector and size) to equal the install-time marker, and the PARTUUID and disk GUID to be unique, before any NVRAM or ESP mutation. An attached block-level clone or a legacy marker is refused. The regression and adversarial tests are in `auto_tests/tests/test_q4os_efi_rollback.py`. The run's Secure Boot values are guest-reported; host-side firmware enforcement was not verified in this run. A running-kernel 6.12.117 to 6.12.122 transition remains unproven. Details are in [SECUREBOOT-MULTIDISTRO-01](../SECUREBOOT-MULTIDISTRO-01.md).


## Update 2026-12-30 UTC: run 52651202218 (head a05df095)

[Run 52651202218](https://github.com/LMhdez/gaslux/actions/runs/52651202218) was a dispatch with baseline `6.12.117-1` and the Secure Boot observation enabled. From the artifact:
- First boot ran the pinned baseline ABI `6.12.117+deb13-cloud-amd64`.
- APT upgraded `linux-image-cloud-amd64` to `6.12.122-1`.
- The post-update reboot ran `6.12.122+deb13-cloud-amd64` with `SecureBoot=1` and `SetupMode=0` (guest-reported).
- Rollback succeeded (`RC=0`) under the ESP-identity guard.

The job still failed:
- **Observation binding.** The Secure Boot observer read the EFI global variables under the wrong vendor GUID and reported `SecureBoot=None`. The fix is pending review.
- **Enforcement.** The OVMF negative control printed a bare `Access Denied`, because this runner's edk2 predates the explicit Secure Boot suffix. Enforcement is therefore `UNVERIFIED`.

Details are in [SECUREBOOT-MULTIDISTRO-01](../SECUREBOOT-MULTIDISTRO-01.md). Q4OS remains outside the stable catalog.

The workflow's QEMU phases and enforcement controls now use a lab-only pinned Debian `ovmf-generic` `2026.11+ds-1`. Its `.deb` and image SHA-256 values are verified before use. This firmware prints the explicit Secure Boot refusal suffix. Q4OS production paths are unchanged. Details are in [SECUREBOOT-MULTIDISTRO-01](../SECUREBOOT-MULTIDISTRO-01.md).


## Update 2026-12-30 UTC: run 52656346768 (head adab9d19, pinned OVMF)

[Run 52656346768](https://github.com/LMhdez/gaslux/actions/runs/52656346768) succeeded. From the artifact:
- **Firmware:** pinned Debian `ovmf-generic` `2026.11+ds-1`, with the CODE and VARS hashes recorded.
- **Kernels:** first boot ran the baseline ABI `6.12.117+deb13-cloud-amd64`. APT upgraded to `6.12.122-1`, and the reboot ran `6.12.122+deb13-cloud-amd64`, with `SecureBoot=1` and `SetupMode=0`.
- **Rollback:** `RC=0` with the ESP-identity guard.
- **Enforcement controls:**
  - the signed ISO loader starts;
  - a tampered copy is refused with `Access Denied -- rejected probably by Secure Boot`;
  - the same tampered copy starts with Secure Boot off.

  Enforcement is therefore `VERIFIED-BY-HOST-NEGATIVE-CONTROL` for this firmware configuration.
- **Observation:** the Secure Boot observation binding passed (`SecureBoot=true` read under the EFI global GUID).

The observer's own shim/GRUB/MokManager chain verification did not run (`chain_artifacts_missing`): the lab invocation omitted `--mok-manager`, which a follow-up commit fixes. Separately, the full AC06 verifier rejects, as expected, because the trusted host report lacks the owned image chain. The VARS identity for the enforcement verdict comes from the host-launched, hash-recorded firmware copies, not from the guest's `SecureBoot=1`. The positive and negative controls used copies of the Secure Boot `nvram-secure.fd`; the Secure Boot-off control used the keyless pinned template. Product admission, Windows return, uninstall and physical hardware remain unproven. Q4OS stays outside the stable catalog.

=======
## Recusa fail-closed no runtime Debian empacotado — 2026-12-30 UTC

Observação 2026-12-30 00:40 UTC, [PR #766](https://github.com/LMhdez/gaslux/pull/766) (draft). Correção [`a61fb640`](https://github.com/LMhdez/gaslux/commit/a61fb640ad0959be06f2b42e0b96b67ea967b7d5) ([evidência](https://github.com/LMhdez/gaslux/pull/766#issuecomment-8204767159)); merge limpo de `main@d6bc1a80` em `06588e1a`.

- **Defeito provado (offline):** com `GASLUX_DISPOSABLE_VM` definido, o runtime Debian empacotado admitia `q4os-native` e executava limpeza partilhada, resize NTFS, `resizepart`, `wipefs`/`mkfs.ext4` e depois o caminho GRUB genérico assinado (`EFI/Libertix`, shim, BootOrder) antes do adaptador, que exige um host live Q4OS nativo (`/etc/q4os_version`), não a ISO debootstrap Gaslux.
- **Correção:** o supervisor `assets/live/libertix-runner-main.sh` recusa `DISTRIBUTION_ID=q4os` logo após o carregamento read-only do plano/estado, antes de diagnósticos persistentes no VFAT de staging e dos handlers de sinal. O instalador `assets/live/libertix-install-main.sh` recusa `q4os-native` com reset de traps e `exit 1`, sem `fail_and_exit`/rollback; o braço de extracção voltou à recusa de `main`. `gaslux-q4os-install.sh` e o workflow de laboratório não mudaram.
- **Testes (offline, host Windows + Git bash):** `test_gaslux_distro_admission.py` + `test_multidistro_runtime_gates.py` = 81 aprovados, 2 skips Linux-only, no head e após o merge de `main`. Os testes de fronteira usam os handlers reais com sentinelas de escrita no staging, escrita destrutiva e rollback; falham sem cada metade da correção e com uma recusa via `die` (rollback, rc 99).
- **Revisão:** revisão técnica independente PASS em `a61fb640` (não é aprovação formal GitHub).
- **Limites:** apenas contratos offline. Sem execução da ISO empacotada, Windows, dual boot, hardware ou ciclo de vida para esta alteração. Q4OS permanece fora do dispatch de produção e do catálogo estável; o backend só é alcançável pelo adaptador directo de laboratório, que não foi alterado.
- **Integração:** #765, #766, #761 e #767 inserem blocos adjacentes no supervisor e editam o mesmo teste de gates; a composição sequencial exige resolução textual desses conflitos (sem dependência entre PRs).
>>>>>>> origin/main
