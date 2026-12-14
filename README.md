# authlog-sentinel: detecção de ataques em logs de autenticação SSH

Ferramenta de linha de comando, em Python e sem dependências externas, que lê os logs de autenticação do OpenSSH (`/var/log/auth.log` no Debian e no Ubuntu, `/var/log/secure` no RHEL e no Fedora) e aponta quatro padrões de ataque: **força bruta**, **password spraying**, **login aceito depois de uma série de falhas** (possível invasão) e **login direto como root**.

Artefato desenvolvido com apoio de IA para a Tarefa 3 da disciplina Laboratório de Engenharia de Artefatos de Software (Unipampa, 2026/2). O relato do processo está em [`docs/RELATO.txt`](docs/RELATO.txt).

## Problema e motivação

Qualquer servidor com SSH exposto na internet recebe tentativas automatizadas de login o tempo todo. As tentativas ficam registradas no `auth.log`, mas em meio a centenas de linhas de ruído. Na prática, o administrador quer responder rápido a três perguntas:

1. Algum IP está tentando senhas em massa (força bruta)?
2. Algum IP está testando muitos usuários diferentes, o que indica enumeração ou password spraying?
3. **Alguma dessas tentativas deu certo?** Esse é o caso crítico: um login aceito logo depois de várias falhas vindas do mesmo IP.

Ferramentas como o fail2ban bloqueiam IPs em tempo real, mas não produzem um relatório auditável de um log que já foi coletado. Também não destacam o caso "falhou várias vezes e depois entrou". O `authlog-sentinel` faz essa análise offline e de forma determinística: a mesma entrada sempre gera a mesma saída. A saída sai em texto, JSON ou CSV, e há um código de saída configurável para uso em cron e em pipelines de CI.

## Objetivo

Analisar um ou mais arquivos de log SSH e produzir uma lista de alertas por IP de origem. Cada alerta traz a regra disparada, a severidade, o período, o número de eventos e os usuários envolvidos.

## Funcionalidades

| Regra | Severidade | Quando dispara (padrões configuráveis) |
|---|---|---|
| `BRUTE_FORCE` | média | ≥ 10 falhas de autenticação do mesmo IP em ≤ 300 s |
| `SPRAY` | média | ≥ 5 usuários distintos tentados pelo mesmo IP em ≤ 300 s |
| `COMPROMISE` | **crítica** | login aceito de um IP que teve ≥ 5 falhas nos 300 s anteriores |
| `ROOT_LOGIN` | alta | login aceito diretamente como `root` |

Outras características:

- Lê os formatos de data do syslog clássico (`Mar  3 08:00:00`) e ISO 8601 (rsyslog/journald). Também lê arquivos `.gz` (logs rotacionados) e a entrada padrão.
- Suporta IPv4 e IPv6. Endereços inválidos são descartados.
- Trata a virada de ano em logs syslog, que não registram o ano.
- Agrupa cada ataque num **episódio**: os eventos seguintes do mesmo IP são somados ao alerta já aberto, em vez de gerar um alerta repetido.
- Não conta duas vezes a mesma tentativa. O OpenSSH registra `Invalid user X` e depois `Failed password for invalid user X`, e só a segunda linha conta como falha.
- Permite ignorar IPs confiáveis com `--allow IP`.
- Com `--fail-on <severidade>`, a ferramenta sai com código 2 quando há alerta daquela severidade ou maior.

## Estrutura do repositório

```
├── authlog_sentinel/
│   ├── parser.py        # leitura e normalização das linhas do sshd
│   ├── detector.py      # regras de detecção com janela deslizante e episódios
│   ├── cli.py           # interface de linha de comando (texto/JSON/CSV)
│   └── __main__.py      # permite "python3 -m authlog_sentinel"
├── examples/auth.log    # log sintético com cenários conhecidos (68 linhas)
├── expected/auth_alerts.json  # saída de referência para o exemplo
├── scripts/
│   ├── reproduzir.sh    # roda o exemplo, compara com expected/ e executa os testes
│   ├── gerar_exemplo.py # gera examples/auth.log de forma determinística
│   └── benchmark.py     # mede desempenho em log sintético grande
├── tests/test_sentinel.py     # 27 testes (parser, detector e CLI)
├── docs/
│   ├── RELATO.txt       # relato do desenvolvimento assistido por IA
│   └── REVISAO_IA.md    # revisão crítica por IA e ações tomadas
├── .github/workflows/ci.yml   # CI: Python 3.9 e 3.12
├── pyproject.toml
└── LICENSE              # MIT
```

# Selos Considerados

Os selos considerados são: Artefatos Disponíveis (SeloD), Artefatos Funcionais (SeloF), Artefatos Sustentáveis (SeloS) e Experimentos Reprodutíveis (SeloR).

# Informações básicas

- **Sistema operacional:** Linux (testado em Ubuntu 24.04). Deve funcionar em macOS e Windows, porque usa só a biblioteca padrão, mas não foi testado nesses sistemas.
- **Hardware:** qualquer CPU x86_64 ou ARM64, 512 MB de RAM livres e menos de 5 MB de disco.
- **Software:** Python ≥ 3.9 (testado com 3.9, 3.12 e 3.13) e bash, para os scripts auxiliares.
- **Tempo:** o exemplo roda em menos de 1 s, e a suíte de testes em menos de 2 s.

# Dependências

Usa **apenas a biblioteca padrão do Python** (`re`, `ipaddress`, `datetime`, `argparse`, `json`, `csv`, `gzip`, `unittest`). Não há `requirements.txt`. A instalação via `pip` é opcional e serve só para criar o comando `authlog-sentinel`.

# Preocupações com segurança

A ferramenta só **lê** arquivos de log. Ela não faz conexões de rede, não bloqueia IPs e não altera o sistema. O log de exemplo é sintético e usa apenas endereços reservados para documentação (RFC 5737 e RFC 3849) e endereços privados, então não contém dados reais. Logs reais têm usuários e IPs, que são dados pessoais: trate os relatórios gerados a partir deles com o mesmo cuidado que os próprios logs.

# Instalação

```bash
git clone https://github.com/Kelvin-camargo/authlog-sentinel.git
cd authlog-sentinel
python3 --version        # precisa ser >= 3.9

# opcional: instala o comando "authlog-sentinel"
python3 -m pip install .
```

# Teste mínimo

```bash
python3 -m authlog_sentinel examples/auth.log --year 2026
```

**Saída esperada** (resumida): `Linhas lidas: 68 | eventos SSH: 63 | ignoradas: 5` e `Alertas: 5`, um alerta `COMPROMISE` (192.0.2.44), um `ROOT_LOGIN` (10.0.0.5), dois `BRUTE_FORCE` (203.0.113.10, com 15 falhas, e 2001:db8::66, com 12) e um `SPRAY` (198.51.100.7, com 8 usuários).

# Experimentos

Para rodar tudo de uma vez:

```bash
bash scripts/reproduzir.sh
```

## Reivindicação #1: detecta exatamente os cenários de ataque do log de exemplo, sem falsos positivos

O `examples/auth.log` tem 7 cenários documentados em `scripts/gerar_exemplo.py`. Cinco são ataques: força bruta IPv4, força bruta IPv6, spraying, falhas seguidas de sucesso e login como root. Os outros dois **não devem gerar alerta**: um atacante lento, com 1 falha a cada 10 minutos, e usuários legítimos que erram a senha uma vez.

```bash
mkdir -p output
python3 -m authlog_sentinel examples/auth.log --year 2026 --format json -o output/auth_alerts.json
diff <(python3 -m json.tool output/auth_alerts.json) <(python3 -m json.tool expected/auth_alerts.json) && echo IGUAL
```

**Resultado esperado:** `IGUAL`. São 5 alertas, um para cada cenário de ataque, e nenhum para os cenários legítimos ou lentos. O IP do spraying faz só 8 tentativas reais e por isso **não** gera `BRUTE_FORCE`, o que mostra que as linhas duplicadas não são contadas duas vezes.

## Reivindicação #2: cada regra se comporta como especificado, inclusive nos casos de borda

```bash
python3 -m unittest discover -s tests -v
```

**Resultado esperado:** `Ran 27 tests ... OK`. Os testes cobrem o limiar exato (10 falhas disparam e 9 não), o atacante fora da janela, o episódio que absorve os eventos seguintes, um novo episódio depois de um silêncio, a lista de IPs ignorados, IPv6, datas ISO com fuso horário, a virada de ano, linhas inválidas e os códigos de saída da CLI.

## Reivindicação #3: escala para logs grandes

```bash
python3 scripts/benchmark.py 500000
```

**Resultado esperado:** processa 500 mil linhas em poucos segundos. Numa VM com 2 vCPU e Python 3.13, mediu entre 3,8 e 4,5 s (110 a 130 mil linhas/s). O tempo muda conforme o hardware. O que se verifica aqui é a ordem de grandeza, porque o algoritmo é linear no número de eventos.

# Exemplos de uso

```bash
# vários arquivos, inclusive rotacionados
authlog-sentinel /var/log/auth.log /var/log/auth.log.2.gz --year 2026

# relatório CSV para planilha
authlog-sentinel /var/log/auth.log --format csv -o alertas.csv

# limiares mais sensíveis e IP de monitoramento ignorado
authlog-sentinel /var/log/auth.log --bf-threshold 5 --window 600 --allow 10.0.0.1

# em cron/CI: código de saída 2 se houver possível invasão
authlog-sentinel /var/log/auth.log --fail-on critical || echo "verificar servidor!"

# lendo do journald
journalctl -u ssh --since today -o short-iso | authlog-sentinel - --format json
```

# Limitações conhecidas

- Só cobre o **OpenSSH**. Outros serviços (FTP, painéis web, PAM fora do sshd) não são analisados.
- Analisa por IP de origem. Ataques **distribuídos**, em que muitos IPs fazem poucas tentativas cada, ficam abaixo dos limiares e não são detectados.
- O alerta `COMPROMISE` é um **indício**, não uma prova: um usuário legítimo que esqueceu a senha e acertou na sexta tentativa também dispara o alerta.
- Logs no formato syslog clássico não têm ano nem fuso horário. A ferramenta usa `--year` e assume UTC. Compare horários com cuidado se o servidor estiver em outro fuso.
- Os limiares padrão (10 falhas, 5 usuários, 300 s) seguem ferramentas como fail2ban e sshguard, mas não foram calibrados com logs reais de produção.
- A ferramenta carrega todos os eventos SSH na memória para ordená-los por horário, então o consumo de memória cresce com o tamanho do log. Isso não é problema para logs de alguns milhões de linhas, mas não é um analisador de streaming contínuo.
- Mensagens de versões muito antigas ou personalizadas do sshd podem não ser reconhecidas. Essas linhas são contadas como "ignoradas".

# Referências

- OpenSSH, `sshd(8)` e `sshd_config(5)`: https://man.openbsd.org/sshd
- MITRE ATT&CK, T1110 Brute Force (T1110.001 Password Guessing, T1110.003 Password Spraying): https://attack.mitre.org/techniques/T1110/
- RFC 5737 (endereços IPv4 para documentação) e RFC 3849 (prefixo IPv6 para documentação).
- fail2ban: https://github.com/fail2ban/fail2ban
- SBSeg 2026, Comitê Técnico de Artefatos: https://doc-artefatos.github.io/sbseg2026/

# LICENSE

MIT. Veja o arquivo [`LICENSE`](LICENSE).
