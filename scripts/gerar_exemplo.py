"""Gera examples/auth.log, um log sintetico e deterministico com cenarios conhecidos.

Todos os IPs sao de blocos reservados para documentacao (RFC 5737 / RFC 3849)
ou privados, portanto o arquivo nao contem dados reais.

Cenarios (o que a ferramenta DEVE e NAO DEVE alertar):
  203.0.113.10  forca bruta: 15 falhas para root em 70 s          -> BRUTE_FORCE
  198.51.100.7  password spraying: 8 usuarios inexistentes        -> SPRAY
  192.0.2.44    6 falhas para 'deploy' e depois login aceito      -> COMPROMISE
  10.0.0.5      login aceito como root                            -> ROOT_LOGIN
  2001:db8::66  forca bruta IPv6: 12 falhas em 55 s               -> BRUTE_FORCE
  203.0.113.99  atacante lento: 1 falha a cada 10 min (9 no total) -> nenhum alerta
  10.0.0.20/21  usuarios legitimos com 1 erro de digitacao          -> nenhum alerta
Tambem inclui linhas de cron, sudo e sshd irrelevantes (devem ser ignoradas).

Uso: python3 scripts/gerar_exemplo.py > examples/auth.log
"""
from datetime import datetime, timedelta

BASE = datetime(2026, 3, 3, 8, 0, 0)
HOST = "srv-web01"
lines = []
pid = [4000]


def emit(dt, msg, prog="sshd"):
    pid[0] += 1
    stamp = dt.strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1) if dt.day < 10 else dt.strftime("%b %d %H:%M:%S")
    lines.append((dt, f"{stamp} {HOST} {prog}[{pid[0]}]: {msg}"))


t = BASE
# ruido e uso legitimo
emit(t, "Server listening on 0.0.0.0 port 22.")
emit(t + timedelta(minutes=1), "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", "CRON")
emit(t + timedelta(minutes=2), "Failed password for alice from 10.0.0.20 port 51022 ssh2")
emit(t + timedelta(minutes=2, seconds=8), "Accepted password for alice from 10.0.0.20 port 51022 ssh2")
emit(t + timedelta(minutes=3), "Accepted publickey for bob from 10.0.0.21 port 40110 ssh2: ED25519 SHA256:abc")
emit(t + timedelta(minutes=3, seconds=5), "pam_unix(sshd:session): session opened for user bob(uid=1001) by (uid=0)")
emit(t + timedelta(minutes=4), "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update", "sudo")

# forca bruta classica
t = BASE + timedelta(minutes=10)
for i in range(15):
    emit(t + timedelta(seconds=5 * i), f"Failed password for root from 203.0.113.10 port {40000 + i} ssh2")

# password spraying com usuarios inexistentes
t = BASE + timedelta(minutes=20)
for i, u in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "git", "ftpuser", "guest"]):
    emit(t + timedelta(seconds=12 * i), f"Invalid user {u} from 198.51.100.7 port {50000 + i}")
    emit(t + timedelta(seconds=12 * i + 1),
         f"Failed password for invalid user {u} from 198.51.100.7 port {50000 + i} ssh2")

# falhas seguidas de sucesso (possivel invasao)
t = BASE + timedelta(minutes=30)
for i in range(6):
    emit(t + timedelta(seconds=9 * i), f"Failed password for deploy from 192.0.2.44 port {41000 + i} ssh2")
emit(t + timedelta(seconds=60), "Accepted password for deploy from 192.0.2.44 port 41010 ssh2")

# login direto como root (configuracao insegura)
emit(BASE + timedelta(minutes=40), "Accepted password for root from 10.0.0.5 port 33333 ssh2")

# forca bruta via IPv6
t = BASE + timedelta(minutes=50)
for i in range(12):
    emit(t + timedelta(seconds=5 * i), f"Failed password for admin from 2001:db8::66 port {42000 + i} ssh2")

# atacante lento (abaixo do limiar na janela de 5 min)
t = BASE + timedelta(hours=2)
for i in range(9):
    emit(t + timedelta(minutes=10 * i), f"Failed password for root from 203.0.113.99 port {43000 + i} ssh2")

emit(BASE + timedelta(hours=4), "Received disconnect from 10.0.0.21 port 40110:11: disconnected by user")

for _, line in sorted(lines, key=lambda x: x[0]):
    print(line)
