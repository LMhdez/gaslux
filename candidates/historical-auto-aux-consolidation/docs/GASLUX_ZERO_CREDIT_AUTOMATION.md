# Gaslux — monitor de progresso sem créditos de IA

## Objetivo

Executar localmente uma verificação read-only de metadados do GitHub e guardar
um relatório JSON/Markdown. Esta proposta não inclui um workflow agendado nem
publica artefactos automaticamente. Sem Copilot, modelos, chaves OpenAI API,
contas de terceiros, PAT ou chamadas a IA.

**O monitor não é um agente de programação.** Os chats do ChatGPT Plus não podem
ser invocados diretamente como uma API ilimitada. A ferramenta não cria PRs,
não escreve no GitHub, não faz merge, não executa instalações e não atesta
recuperação de Windows ou Linux.

## Execução local

Definir `GITHUB_TOKEN` com acesso de leitura ao repositório e executar:

    python auto_tests/tools/gaslux_zero_credit_monitor.py

Por omissão, os ficheiros são guardados em `artifacts/gaslux-monitor/`.
`GITHUB_STEP_SUMMARY` é opcional e só recebe o relatório se for definido pelo
ambiente chamador. O workflow agendado da PR de origem foi deliberadamente
omitido; esta ferramenta, por si só, não agenda execuções.

Os pedidos HTTP só aceitam `https://api.github.com` e recusam redirecionamentos,
para não encaminhar o cabeçalho de autorização para outro destino.

## O que mede

- HEADs dev e main;
- PRs abertas/draft e bases diretas em dev;
- merges recentes em dev;
- amostra limitada de estados das Actions;
- uma fila heurística de PRs para investigação **manual**.

A fila não é um veredito de prontidão. Verificar diffs, testes realmente
executados (incluindo passos SKIPPED), evidências de QEMU/Windows e segurança
antes de qualquer integração.

## Testes locais

    python -m unittest auto_tests.tests.test_gaslux_zero_credit_monitor -v

## O que permanece manual ou requer um motor de IA

O Supervisor e Prompt Engineer do ChatGPT podem usar o relatório como contexto.
Não existe mecanismo suportado para GitHub Actions enviar prompts ilimitados ao
ChatGPT Plus e obter respostas via API sem consumo associado.

Uma eventual etapa autónoma com LLM **fica desativada** até existir uma solução
explicitamente autorizada e compatível com orçamento adicional de 0 €.
