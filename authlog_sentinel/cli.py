"""Interface de linha de comando do authlog-sentinel."""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .detector import SEVERITY_ORDER, Config, detect, max_severity
from .parser import ParseStats, parse_lines


def _open(path: str):
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    p = Path(path)
    if p.suffix == ".gz":
        return gzip.open(p, "rt", encoding="utf-8", errors="replace")
    return open(p, encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="authlog-sentinel",
        description="Detecta forca bruta, password spraying e possiveis invasoes "
                    "em logs de autenticacao SSH (auth.log/secure).")
    ap.add_argument("logs", nargs="+", help="arquivos de log (.log, .gz) ou '-' para stdin")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="ano dos registros no formato syslog sem ano (padrao: ano atual)")
    ap.add_argument("--window", type=int, default=300, help="janela em segundos (padrao 300)")
    ap.add_argument("--bf-threshold", type=int, default=10,
                    help="falhas na janela para BRUTE_FORCE (padrao 10)")
    ap.add_argument("--spray-users", type=int, default=5,
                    help="usuarios distintos na janela para SPRAY (padrao 5)")
    ap.add_argument("--compromise-failures", type=int, default=5,
                    help="falhas antes de um login aceito para COMPROMISE (padrao 5)")
    ap.add_argument("--allow", action="append", default=[], metavar="IP",
                    help="IP a ignorar (pode repetir)")
    ap.add_argument("--format", choices=("text", "json", "csv"), default="text")
    ap.add_argument("--output", "-o", help="arquivo de saida (padrao: stdout)")
    ap.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), default=None,
                    help="sai com codigo 2 se houver alerta com esta severidade ou maior "
                         "(uso em CI/cron)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def render(alerts, stats: ParseStats, fmt: str) -> str:
    if fmt == "json":
        return json.dumps({
            "summary": {"lines": stats.total, "events": stats.parsed,
                        "ignored": stats.ignored, "events_by_kind": dict(sorted(stats.by_kind.items())),
                        "alerts": len(alerts)},
            "alerts": [a.to_dict() for a in alerts]}, indent=2, ensure_ascii=False) + "\n"
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["rule", "severity", "ip", "first_seen", "last_seen", "count", "users", "detail"])
        for a in alerts:
            w.writerow([a.rule, a.severity, a.ip, a.first_seen, a.last_seen, a.count,
                        ";".join(a.users), a.detail])
        return buf.getvalue()
    lines = [f"Linhas lidas: {stats.total} | eventos SSH: {stats.parsed} | ignoradas: {stats.ignored}",
             f"Alertas: {len(alerts)}", ""]
    for a in alerts:
        lines.append(f"[{a.severity.upper():8s}] {a.rule:<12s} {a.ip:<40s} {a.detail}")
        lines.append(f"{'':11s}de {a.first_seen} ate {a.last_seen}; usuarios: {', '.join(a.users)}")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config(window=args.window, bf_threshold=args.bf_threshold,
                 spray_users=args.spray_users, compromise_failures=args.compromise_failures,
                 allowlist=frozenset(args.allow))
    try:
        cfg.validate()
    except ValueError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    stats = ParseStats()
    events = []
    for path in args.logs:
        try:
            with _open(path) as fh:
                events.extend(parse_lines(fh, year=args.year, tz=timezone.utc, stats=stats))
        except OSError as exc:
            print(f"erro: nao foi possivel ler {path}: {exc}", file=sys.stderr)
            return 1
    alerts = detect(events, cfg)
    out = render(alerts, stats, args.format)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.fail_on and max_severity(alerts) >= SEVERITY_ORDER[args.fail_on]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
