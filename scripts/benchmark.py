"""Mede o desempenho em um log sintetico grande (padrao: 500 mil linhas).

Uso: python3 scripts/benchmark.py [N_LINHAS]
Gera o log em memoria (deterministico, semente fixa), roda parser + detector e
imprime linhas/segundo. Nao grava arquivos.
"""
import random
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from authlog_sentinel.detector import Config, detect  # noqa: E402
from authlog_sentinel.parser import ParseStats, parse_lines  # noqa: E402

n = int(sys.argv[1]) if len(sys.argv) > 1 else 500_000
rng = random.Random(42)
t = datetime(2026, 3, 3)
lines = []
for i in range(n):
    t += timedelta(seconds=rng.choice((0, 0, 1)))
    ip = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
    r = rng.random()
    if r < 0.6:
        msg = f"Failed password for root from {ip} port {rng.randrange(1024, 65535)} ssh2"
    elif r < 0.7:
        msg = f"Accepted publickey for user{rng.randrange(50)} from {ip} port 22 ssh2"
    else:
        msg = "pam_unix(sshd:session): session closed for user bob"
    lines.append(f"{t:%b} {t.day:>2} {t:%H:%M:%S} host sshd[{i}]: {msg}")

st = ParseStats()
t0 = time.perf_counter()
alerts = detect(parse_lines(lines, year=2026, stats=st), Config())
dt = time.perf_counter() - t0
print(f"linhas={n} eventos={st.parsed} alertas={len(alerts)} tempo={dt:.2f}s "
      f"({n / dt:,.0f} linhas/s)")
