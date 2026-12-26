# PERFORMANCE-01

## Baseline

A inspeção usou o commit `51e53387d2803e4e931d2becba47532878c9fca2`. Os tempos abaixo são a duração dos passos registada pela API de Actions e, quando indicado, o relógio monotónico do recibo do harness. Todos os runs pediram Windows 11 UEFI/GPT e Mint.

| Run | Preparar, descarregar e verificar Windows | Passo Linux ISO e lifecycle | Fase Windows no recibo | Aceleração |
| --- | ---: | ---: | ---: | --- |
| [51971409004](https://github.com/LMhdez/gaslux/actions/runs/51971409004) | 145 s | 373 s | 118,64 s, falhou no collector | KVM |
| [51974141990](https://github.com/LMhdez/gaslux/actions/runs/51974141990) | 266 s | 777 s | 101,94 s, falhou no collector | KVM |
| [51982134952](https://github.com/LMhdez/gaslux/actions/runs/51982134952) | 226 s | 5 382 s | 4 200,12 s, timeout antes da resposta do collector | KVM |

A mediana do passo Windows foi 226 s. Os três recibos usam a opção explícita `-accel kvm`, sem fallback TCG na linha de comando. O terceiro serial só mostra o arranque em OVMF. A espera pelo primeiro marcador fica agora limitada ao timeout normal da fase, por omissão 300 s, com os 4 200 s reservados à execução do produto após o collector responder. Nenhum destes recibos contém uma medição bem-sucedida de instalação, reinício Linux, atualização ou rollback. O passo agregado inclui download da ISO, bootstrap e seed, além de QEMU. A diferença entre o passo e a fase Windows não permite atribuir segundos a cada operação. Nenhum valor desta tabela é uma amostra de uma iteração que chegou ao handoff.

O workflow mede agora download, hash de transporte, descompressão e hash QCOW2 em separado. Mede também download da ISO, preparação EFI e preparação do guest. O runner emite o hash e as fases do guest com tempo monotónico, confirma a aceleração com QMP e repete o último marco confirmado a cada 10 segundos com o volume e a inatividade do serial. A fase de atualização divide a aplicação e a verificação após reboot. O boot Windows pós-uninstall tem uma fase própria.

Depois da #684, o [run 51996913504](https://github.com/LMhdez/gaslux/actions/runs/51996913504) mediu 195 s no passo de preparação Windows e 577 s no passo que combina a preparação Linux e o lifecycle. Em KVM, o collector respondeu e o produto chegou a `compatibility-running`. A fase Windows falhou aos 285,27 s e nenhuma fase Linux foi executada. Após a #685, o [run 52001413179](https://github.com/LMhdez/gaslux/actions/runs/52001413179) voltou a falhar na fase Windows em KVM aos 279,37 s, depois de `compatibility-running` e antes de criar um corte verificado. Estes runs servem para diagnóstico da aceitação, fora da amostra de iterações bem-sucedidas.

## Três níveis

- **FAST** executa `python3 -B -m unittest discover -s auto_tests/tests -p 'test_gaslux_vm_*.py' -v` e `python3 -B -m unittest auto_tests.tests.test_gaslux_qemu_checkpoint_controller -v` no job `lifecycle_contract` do workflow existente `gaslux-vm-matrix.yml`. Os contratos abrem duas derivações reais com QEMU/QMP e testam rejeições de token, transação, configuração, commit, ISO e OVMF.
- **TARGETED** usa o corte anterior ao handoff Linux. A opção `--save-targeted-checkpoint` conserva o corte que passou o binding do produto real, o ACK, os documentos offline e a verificação de identidade e geometria Windows. Substituir a opção de captura por `--resume-targeted TOKEN --checkpoint-transaction-id ID --target-phase FASE` com os mesmos argumentos de origem e um novo diretório de evidência. Executa a sequência real desde `linux_install_handoff` até à fase pedida, inclusive. Windows, atualização e rollback executam as verificações normais quando fazem parte da sequência. A referência histórica serve à comparação de integridade e é mantida fora dos resultados executados. Cada tentativa tem um ID e um overlay próprios.
- **FULL** é o caminho por omissão de `gaslux_vm_lifecycle_runner.py`. Arranca com Windows, executa as seis fases e aplica os gates já existentes para release. O workflow protegido aceita `vm_role=mint+zorin` com UEFI/GPT para usar dois runners padrão. BIOS/MBR continua fora do lifecycle instrumentado. A matriz segue o catálogo atual e não habilita novos backends.

O token SHA-256 fixa os metadados privados e o manifesto do controlador. O runner rejeita divergências no commit do produto e do harness, media, firmware, seed, perfil QEMU, dependências instaladas, identidade de origem ou transação. O checkout de harness tem de ter os ficheiros rastreados limpos. O corte continua no workspace do runner que o criou. O controlador verifica as cópias e a cadeia de origem. Cada tentativa grava num overlay derivado e numa cópia de OVMF VARS. A limpeza do job remove o workspace privado. A concorrência entre distribuições fica limitada a dois runners públicos padrão, uma VM por runner.

## Media

O R2 e o transporte alternativo continuam no ambiente protegido existente. A imagem Windows, os seus overlays e os checkpoints ficam no workspace privado. O upload do job protegido é restrito a JSON produzido pelo workflow. O objeto comprimido mantém a sua própria verificação e a QCOW2 descomprimida tem de corresponder à referência confiável. Para media já em QCOW2, o mesmo hash calculado no transporte serve de referência. O runner volta a verificar a cadeia antes do arranque. A ISO Linux fica local ao runner e volta a ser verificada pelo runner em cada tentativa. O bootstrap apenas constrói o disco GRUB e prescinde da leitura do ficheiro ISO.

O produto valida a ISO pela publicação assinada e usa um caminho de download pertencente ao plano. O harness resolve outro ponto de entrada a partir do catálogo do checkout confiável. Partilhar bytes entre os dois exige provar que tamanho, SHA-256 e identidade do artefacto coincidem, e manter a verificação independente dos dois consumidores. A revisão não introduz uma montagem host↔Windows nem modifica o downloader do produto. Os jobs de distribuições distintas continuam a obter a imagem Windows separadamente para manter a proveniência e o isolamento nos runners efémeros.

## Benchmark protegido

O relógio começa com o candidato já compilado e exclui a fila e o job anterior de build, comuns ao candidato exato. No `main` autorizado, despachar `gaslux-agent-lifecycle-research.yml` com `run_vm_lifecycle=true`, `benchmark_targeted=true`, `vm_platform=windows11-uefi-gpt` e `vm_role=mint` ou `mint+zorin`. Após o FULL, o workflow mede três iterações quentes na mesma máquina até `benchmark_phase`, por omissão o handoff Linux. O relógio frio arranca antes do checkout do harness protegido e termina na fase selecionada, desde que esta seja verificada. Inclui preparação, transferências, verificação de media, arranque e corte Windows, validação do checkpoint e execução. Cada relógio quente começa antes de lançar o runner e acaba depois da verificação e limpeza. A transferência adicional é zero quando a media já está no mesmo runner. O JSON inclui o tempo de parede, os totais separados de preparação Windows e Linux e as medições por fase.

Cada job fornece uma amostra fria. Para verificar a meta de 70%, recolher pelo menos três jobs bem-sucedidos por cenário e comparar as medianas frias e quentes com a mesma combinação de distro, Windows, produto, runner e aceleração. Um collector que falha por timeout não entra na amostra. A contenção de esperas em falhas aparece apenas como diagnóstico. Em TARGETED, a verificação de preparação calcula SHA-256 uma vez por cópia imutável do checkpoint e rejeita alteração da identidade, tamanho, mtime ou ctime antes do arranque. Após QEMU, o controlador volta a ler e verificar criptograficamente o corte e a origem. FULL conserva a verificação independente.

O job privado só executa harness do `main` confiável. A execução protegida fica a cargo do Freebuff enquanto o controlador e os benchmarks públicos avançam em separado. [Pedido de coordenação e evidência necessária para a retoma](https://github.com/LMhdez/gaslux/pull/682#issuecomment-8101551844).

## Reutilização entre runners

O controlador `auto_tests/tools/gaslux_qemu_checkpoint_controller.py` implementa agora exportação e importação portátil (`gaslux-vm-portable-checkpoint-v1`) com separação explícita entre **identidade criptográfica dos conteúdos** (`content_id` e `bundle_sha256`) e **identidade local de ficheiros** (`local-identity.json`, schema `gaslux-vm-local-checkpoint-identity-v1`):

- `export_portable_checkpoint` revalida cópias e origens, preserva o `manifest.json` original (incluindo `dev`/`ino` e caminhos de origem como proveniência) e empacota o manifesto portátil, o manifesto original, todas as camadas `layer-*.qcow2` e `OVMF_VARS.fd` (além de `targeted.json`/`baseline.serial` se presentes) num arquivo tar determinístico comprimido com `zstd`.
- `import_portable_checkpoint` valida o `bundle_sha256` antes de descomprimir, rejeita travessia de caminhos, symlinks, hardlinks, duplicados e excesso de bytes extraídos, revalida `content_id`, manifesto original, transação, `candidate_head`, plataforma, distro, `iso_sha256`, `source_sha256`, `ovmf_code_sha256` e cabeçalhos QCOW2. Em seguida, cria uma cadeia local rebased (`local-layer-*.qcow2`) apontada às camadas importadas sem alterar os bytes de proveniência `layer-*.qcow2`, e grava um **novo** `local-identity.json` ligando todos os ficheiros locais ao `(dev, ino, size, sha256)` do runner de destino.
- `verify_pre_linux_checkpoint_portable`, `create_portable_child_overlay` e `verify_portable_child_overlay` mantêm as verificações locais de inode após a importação (substituição ou mutação pós-importação continua a falhar fechado com `checkpoint_local_identity_changed`). A verificação de mesmo runner (`verify_pre_linux_checkpoint`) continua a falhar fechado noutro runner (`checkpoint_file_missing`).
- `evaluate_r2_quota_budget` impõe uma margem de segurança de 80% sobre a quota gratuita Standard do R2 (10 GB-mês de armazenamento, 1 M operações Class A e 10 M operações Class B, egress gratuito) e falha fechado (`r2_quota_exceeded`) se o custo adicional não for zero.
- `is_deletable_checkpoint_key` e `plan_checkpoint_retention` restringem a limpeza ao prefixo `gaslux-checkpoints/` com extensões explícitas (`.tar.zst`, `.tar`, `.meta.json`), protegem explicitamente qualquer objeto fora do prefixo ou contendo padrões de imagens Windows/base/golden e aplicam limites de contagem, idade e bytes.

**Decisão de produção (custo zero e KISS):** o transporte persistente em R2 **não** está ativado no workflow protegido `gaslux-agent-lifecycle-research.yml`. A ocupação atual da conta R2, o tamanho real do primeiro delta Windows genuíno e o tempo efetivo de transferência ponta a ponta continuam por medir; enquanto não ficar provado que a transferência é mais rápida do que a reconstrução local e cabe na quota gratuita efetiva, a retoma local no mesmo job permanece o caminho de produção. O probe opcional `performance_cross_runner_probe` em `gaslux-vm-matrix.yml` demonstra a portabilidade entre dois runners `ubuntu-24.04` distintos usando apenas um corte QCOW2/OVMF sintético e sem segredos nem media privada. [Preços e cálculo da utilização de R2](https://developers.cloudflare.com/r2/pricing/) · [Acesso a artefactos de GitHub Actions](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts).

**Evidência entre dois runners distintos** ([run 52009466731](https://github.com/LMhdez/gaslux/actions/runs/52009466731), commit `4801b5b`, sintético sem media privada):

- Runner A `ip-10-0-129-32` (inode `1598787`) → Runner B `runnervmdxvd2` (inode `4727900`), `distinct_inodes=true`.
- `same_runner_check_rejected_on_b=true`, `portable_verified=true`, `private_media_exposed=false`.
- Tamanho: `939 232 B` descomprimido → `1 885 B` (`zstd`, rácio `0,002`); custo adicional R2 estimado: `USD 0,00` (`within_free_tier=true`, margem de 80%).
- Tempos medidos: captura `0,0557 s` boot / `0,0072 s` corte; exportação `0,0046 s` (`verify 0,001 s`, `archive 0,0011 s`, `compress 0,002 s`); download `0,7093 s`; importação `0,0195 s` (`hash 0,0001 s`, `extract 0,009 s`, `verify 0,0022 s`, `bind_local 0,008 s`); retoma QEMU/QMP + escrita `qemu-io` + revalidação `0,137 s`.
- Todos os jobs do run (`lifecycle_contract`, `portable_checkpoint_export`, `portable_checkpoint_import`) passaram. Estes tempos são de um corte **sintético**; o benchmark protegido e o FULL com Windows genuíno continuam dependentes do checkpoint válido da aceitação Freebuff (`main` em `1df30d6`, incluindo #684, #685 e #687).

## Benchmark independente

No workflow existente `gaslux-vm-matrix.yml`, o input `performance_benchmark=true` executa três pares Zorin em runners padrão. A série TCG usa até dois jobs em simultâneo e a série `performance_benchmark_accel=kvm` usa um. A segunda exige KVM confirmado por QMP em todos os boots e usa o mesmo marcador e protocolo de shutdown nos dois lados. Cada par mede a preparação e transferência da ISO, a origem e o handoff inicial, depois retoma o mesmo corte num novo overlay. Ambos os handoffs exigem kernel observado, QMP/VNC/SSH ligados ao processo correto e um evento QMP de shutdown limpo iniciado pelo guest com saída zero. Na retoma, o marcador real `zorin login:` permite pedir o shutdown ACPI imediatamente. Os timeouts do probe mantêm-se. Estes pares usam Linux real e medem o percurso de prova do controlador. O benchmark do produto precisa do corte Windows genuíno no laboratório protegido.

## Evidência do controlador

| Distro | QEMU | Arranque e shutdown da origem | Arranque e shutdown da derivação | Resultado |
| --- | --- | ---: | ---: | --- |
| Mint 22.3 | TCG | 394,30 s | 389,10 s | [Corte e derivação verificados](https://github.com/LMhdez/gaslux/actions/runs/51994003278/job/160758546565) |
| Zorin 18.1 | TCG | 387,12 s | 387,19 s | [Corte e derivação verificados](https://github.com/LMhdez/gaslux/actions/runs/51994003278/job/160758546260) |

A [matriz de prova pública](https://github.com/LMhdez/gaslux/actions/runs/51994003278) executou as duas distribuições em paralelo e terminou com sucesso em ambas.

| Série pública Zorin | Pares bem-sucedidos | Mediana fria | Mediana de retoma | Redução |
| --- | ---: | ---: | ---: | ---: |
| [TCG, caminho inicial do probe](https://github.com/LMhdez/gaslux/actions/runs/51998303748) | 3 | 842,51 s | 296,68 s | 64,79% |
| [KVM, protocolo de shutdown igual](https://github.com/LMhdez/gaslux/actions/runs/52000756376) | 3 | 180,89 s | 56,69 s | 68,66% |
| [KVM, observação de prontidão sem espera fixa na retoma](https://github.com/LMhdez/gaslux/actions/runs/52002354846) | 3 | 215,53 s | 59,94 s | 72,19% |

A redução é `1 − mediana(retoma) / mediana(execução a frio)`. Na série KVM final, os pares a frio e em retoma foram 203,417/59,942 s, 215,528/67,006 s e 356,176/56,693 s. As três retomas concluíram o arranque da derivação e o shutdown limpo. A transferência adicional na retoma local foi zero. Os tempos frios de preparação e transferência foram 82,006 s, 79,590 s e 241,192 s.

A série final ultrapassou os 70% no cenário público com preparação e transferência completas a frio. Com media e preparação já disponíveis, a mediana fria é 121,41 s e a redução é 50,63%. A retoma da série final foi mais lenta do que a retoma da primeira série KVM. A diferença entre as séries não demonstra um ganho isolado da frequência de observação. O benchmark Windows genuíno continua sem amostras válidas.
