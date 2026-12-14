# Revisão crítica do artefato por IA (etapa 2.3 da Tarefa 3)

## Prompt usado

> Você é revisor do Comitê Técnico de Artefatos do SBSeg 2026. Avalie criticamente o artefato `authlog-sentinel` (código, README, testes e exemplos), considerando os quatro selos: Disponível (D), Funcional (F), Sustentável (S) e Reprodutível (R). Para cada selo, diga se ele seria concedido e por quê. Liste os problemas concretos que você encontrar, com arquivo e trecho, separados em: (a) erros de funcionamento, (b) lacunas de documentação, (c) riscos à reprodutibilidade e (d) melhorias opcionais. Não elogie: aponte problemas.

**Modelo:** Claude Opus 5.5 (Anthropic), na mesma sessão que desenvolveu o código.
**Limitação desta revisão:** quem revisou foi o mesmo modelo que escreveu o código, e isso tende a deixar passar os próprios vieses. Recomendação: repetir a revisão com outro modelo, de outro provedor (por exemplo, GPT ou Gemini), usando o mesmo prompt, e registrar as diferenças aqui.

## Problemas encontrados e o que foi feito

| # | Tipo | Problema | Ação |
|---|---|---|---|
| 1 | (a) erro | A mesma tentativa contava duas vezes: o OpenSSH registra `Invalid user X from IP` e depois `Failed password for invalid user X from IP`. Com isso, o IP de spraying (8 tentativas) gerava um falso `BRUTE_FORCE` com "16 falhas". | **Corrigido.** A linha `Invalid user` passou a ser uma "sondagem" (`INVALID_PROBE`), que conta para o spraying mas não como falha. Teste: `test_spray_sem_contagem_dupla`. |
| 2 | (a) erro | O alerta congelava a contagem no momento em que disparava ("10 falhas"), mesmo quando o ataque continuava (15 falhas reais). | **Corrigido.** Foram criados episódios: os eventos seguintes do mesmo IP, dentro da janela, atualizam o mesmo alerta. Testes: `test_episodio_agrega_eventos_seguintes` e `test_novo_episodio_apos_silencio`. |
| 3 | (a) lacuna de detecção | Em servidores só com chave, o atacante costuma aparecer apenas como `Connection closed by authenticating user root ... [preauth]`, sem a linha `Failed password`. Essas linhas eram ignoradas. | **Corrigido em parte.** Essas linhas agora contam como sondagem, para o spraying. Elas **não** contam como falha de força bruta, para não contar duas vezes nos servidores que registram os dois tipos de linha. A limitação está no README. Teste: `test_preauth_close_e_sondagem`. |
| 4 | (c) reprodutibilidade | Em Python 3.9, `datetime.fromisoformat` não aceita fuso sem dois-pontos (`-0300`) nem frações com número de dígitos diferente de 3 ou 6. O README promete Python ≥ 3.9. | **Corrigido.** As datas são normalizadas antes da conversão. A suíte foi executada em Python 3.9, 3.12 e 3.13, e o CI testa 3.9 e 3.12. |
| 5 | (b) documentação | O rascunho do README dizia "testado em Debian 12" e "macOS/Windows", sem que isso tivesse acontecido. | **Corrigido.** O README agora só afirma o que foi testado: Ubuntu 24.04 e Python 3.9, 3.12 e 3.13. |
| 6 | (d) melhoria | Os dicionários de estado por IP nunca eram limpos, e a memória crescia com o número de IPs distintos. | **Corrigido.** Uma limpeza periódica remove os IPs inativos, sem mudar o resultado. Continua na memória a lista de eventos, que é ordenada; isso está nas limitações. |
| 7 | (d) melhoria | Não detecta ataques distribuídos (muitos IPs com poucas tentativas cada). | **Não implementado (justificativa).** Exigiria correlacionar por usuário ou por sub-rede e outro conjunto de limiares, o que está fora do escopo desta versão. Está registrado nas limitações. |
| 8 | (d) melhoria | Os limiares padrão não foram calibrados com logs reais. | **Não implementado (justificativa).** Não havia logs reais disponíveis, e publicar logs reais exporia dados pessoais. Os valores foram escolhidos por analogia com fail2ban e sshguard, e isso está declarado no README. |

## Avaliação por selo (após as correções)

- **D (Disponível):** atende, se publicado em repositório público com licença MIT e uma tag de versão (por exemplo, `v1.0.0`). Para atender plenamente, falta arquivar no Zenodo com DOI.
- **F (Funcional):** atende. Instalação de um passo, sem dependências, teste mínimo com saída descrita e CLI com `--help`.
- **S (Sustentável):** atende. O código está separado em módulos (`parser`, `detector` e `cli`) com docstrings, há 27 testes e o CI roda em duas versões do Python.
- **R (Reprodutível):** atende. `scripts/reproduzir.sh` compara a saída com `expected/auth_alerts.json` e confere byte a byte, e o exemplo é gerado de forma determinística. Uma ressalva: a reivindicação de desempenho depende do hardware.
